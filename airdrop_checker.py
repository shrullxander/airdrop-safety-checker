#!/usr/bin/env python3
"""airdrop-checker — heuristic risk checker for airdrop links and contracts.

Read-only safety tool. It never asks for private keys, seed phrases, a wallet
connection, or signatures. It only reads public information and flags common
scam patterns.

    python3 airdrop_checker.py --url https://example-airdrop.xyz
    python3 airdrop_checker.py --contract 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
    python3 airdrop_checker.py --url https://example.com --json

Heuristics catch common scams, not all of them. A LOW score is not a
guarantee that something is safe — always verify links from the project's
official channels (official X account, Discord, docs) before interacting.
"""

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

VERSION = "1.0.0"
TIMEOUT = 12
UA = {"User-Agent": "airdrop-checker/1.0 (+https://github.com/shrullxander/airdrop-safety-checker)"}

# ---------------------------------------------------------------------------
# Known official domains (registrable domain -> project name).
# An exact match means the link is the project's real site. Anything that
# merely *looks like* one of these is treated as suspicious.
# ---------------------------------------------------------------------------
KNOWN_OFFICIAL = {
    "uniswap.org": "Uniswap",
    "aave.com": "Aave",
    "opensea.io": "OpenSea",
    "metamask.io": "MetaMask",
    "binance.com": "Binance",
    "coinbase.com": "Coinbase",
    "kraken.com": "Kraken",
    "lido.fi": "Lido",
    "arbitrum.io": "Arbitrum",
    "optimism.io": "Optimism",
    "zksync.io": "ZKsync",
    "starknet.io": "Starknet",
    "layerzero.network": "LayerZero",
    "wormhole.com": "Wormhole",
    "solana.com": "Solana",
    "phantom.app": "Phantom",
    "jup.ag": "Jupiter",
    "raydium.io": "Raydium",
    "pancakeswap.finance": "PancakeSwap",
    "sushiswap.com": "SushiSwap",
    "curve.fi": "Curve",
    "balancer.fi": "Balancer",
    "1inch.io": "1inch",
    "eigenlayer.xyz": "EigenLayer",
    "ether.fi": "ether.fi",
    "ethena.fi": "Ethena",
    "pendle.finance": "Pendle",
    "blur.io": "Blur",
    "magiceden.io": "Magic Eden",
    "ens.domains": "ENS",
    "snapshot.org": "Snapshot",
    "etherscan.io": "Etherscan",
    "solscan.io": "Solscan",
    "dexscreener.com": "DEX Screener",
    "coingecko.com": "CoinGecko",
    "coinmarketcap.com": "CoinMarketCap",
}

# TLDs abused in phishing far more often than average (APWG / Spamhaus data).
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "fit", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "live", "info", "online", "site", "fun", "icu", "cyou",
    "work", "rest", "cam", "sbs", "quest", "mom", "lat", "bar", "party",
    "trade", "review", "country", "kim", "men", "bid", "win", "loan",
    "racing", "stream", "date", "faith", "cricket", "accountant", "science",
}

URL_SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "cutt.ly",
    "rebrand.ly", "shorturl.at", "t.ly", "shorte.st", "ow.ly", "buff.ly",
    "bit.do", "mcaf.ee", "su.pr", "cli.re", "qr.ae", "v.gd", "tr.im",
    "rb.gy", "s.id", "tiny.cc", "lnk.bio", "linktr.ee",
}

# Function names that give a contract owner dangerous control. A legit token
# can have some of these by design (e.g. USDC has mint/blacklist/pause) —
# they are flagged as *capabilities*, not proof of a scam.
DANGEROUS_FUNCTIONS = {
    "mint": ("can mint new tokens out of thin air", 15),
    "burn": ("can burn tokens from any holder", 10),
    "pause": ("can pause all transfers", 10),
    "unpause": ("can unpause transfers", 0),
    "blacklist": ("can blacklist addresses and freeze their funds", 15),
    "setFee": ("can change trading fees", 10),
    "setTax": ("can change buy/sell tax", 10),
    "setMaxTxAmount": ("can limit how much anyone can transfer", 5),
    "setMaxWallet": ("can limit how much anyone can hold", 5),
    "excludeFromFees": ("can exempt addresses from fees", 5),
    "renounceOwnership": ("owner can renounce ownership", 0),
    "transferOwnership": ("ownership can be transferred", 5),
    "setRouter": ("can change the DEX router", 10),
    "setMarketingWallet": ("can redirect marketing fees", 5),
    "setLiquidityFee": ("can change the liquidity fee", 5),
    "enableTrading": ("trading can be switched on/off", 10),
    "antiBot": ("has anti-bot controls", 5),
    "setCooldown": ("can set buy/sell cooldowns", 5),
    "whitelist": ("can whitelist addresses", 5),
}

OWNER_SELECTOR = "0x8da5cb5b"          # owner()
IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"  # EIP-1967
ZOS_IMPL_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"  # legacy zos proxy
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

BLOCKSCOUT_API = "https://eth.blockscout.com/api/v2"
SOURCIFY_API = "https://sourcify.dev/server/v2/contract"
PUBLIC_RPC = "https://ethereum.publicnode.com"  # no key required


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def levenshtein(a, b):
    """Classic edit distance (case-insensitive)."""
    a, b = a.lower(), b.lower()
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable_domain(host):
    """Best-effort registrable domain (last two labels)."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return host.lower().rstrip(".")
    return ".".join(parts[-2:])


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def has_confusables(text):
    """Non-Latin lookalike letters (Cyrillic/Greek) mixed into a domain."""
    for ch in text:
        if ch.isalpha():
            try:
                name = unicodedata.name(ch, "")
            except ValueError:
                continue
            if name.startswith(("CYRILLIC", "GREEK")):
                return True
    return False


def fetch_json(url, **kwargs):
    """GET JSON with one retry on rate-limit / server errors."""
    import time
    for attempt in range(2):
        try:
            r = requests.get(url, headers=UA, timeout=TIMEOUT, **kwargs)
            if r.status_code == 200:
                return r.json()
            if r.status_code not in (429, 500, 502, 503, 504):
                return None
        except Exception:
            pass
        if attempt == 0:
            time.sleep(1.5)
    return None


def rpc_call(method, params):
    try:
        r = requests.post(
            PUBLIC_RPC,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            headers=UA,
            timeout=TIMEOUT,
        )
        data = r.json()
        return data.get("result")
    except Exception:
        return None


def domain_age_days(host):
    """Registration age via RDAP (best effort — often blocked, returns None)."""
    reg = registrable_domain(host)
    for url in (
        f"https://rdap.org/domain/{reg}",
        f"https://rdap.verisign.com/net/v1/domain/{reg}",
    ):
        try:
            r = requests.get(url, headers={**UA, "Accept": "application/rdap+json"},
                             timeout=8, allow_redirects=True)
            if r.status_code != 200:
                continue
            data = r.json()
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    return (datetime.now(timezone.utc) - dt).days
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# URL mode
# ---------------------------------------------------------------------------
def check_url(raw_url):
    url = raw_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    flags = []  # (points, message)
    notes = []
    score = 0

    def flag(points, message):
        nonlocal score
        flags.append((points, message))
        score += points

    if not host:
        return {"target": raw_url, "error": "Could not parse a domain from this URL."}

    reg = registrable_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    # --- trusted: exact known official domain ------------------------------
    if reg in KNOWN_OFFICIAL:
        notes.append(f"Domain matches the known official site of {KNOWN_OFFICIAL[reg]}.")
        if host != reg:
            notes.append(f"Subdomain of the official domain: {host}.")
        return {"target": url, "host": host, "score": 0, "level": "LOW",
                "flags": [], "notes": notes, "verdict": "trusted"}

    # --- structural red flags ----------------------------------------------
    if parsed.scheme == "http":
        flag(10, "Uses plain HTTP, not HTTPS.")
    if is_ip(host):
        flag(30, "The link points to a raw IP address instead of a domain name.")
    if "xn--" in host or any(ord(c) > 127 for c in host):
        flag(40, "Internationalized domain (punycode / non-ASCII) — classic homograph trick.")
    elif has_confusables(host):
        flag(40, "Contains Cyrillic/Greek lookalike letters (homograph attack).")
    if host in URL_SHORTENERS or reg in URL_SHORTENERS:
        flag(15, "URL shortener — the real destination is hidden.")
    if tld in SUSPICIOUS_TLDS:
        flag(15, f".{tld} is a TLD abused in phishing far more often than average.")

    # --- typosquat vs known official domains --------------------------------
    best, best_dist = None, 99
    for known in KNOWN_OFFICIAL:
        d = levenshtein(reg, known)
        if d < best_dist:
            best, best_dist = known, d
    if best_dist == 1:
        flag(35, f"One character away from the official {KNOWN_OFFICIAL[best]} domain ({best}) — likely a typo-squat.")
    elif best_dist == 2:
        flag(20, f"Very close to the official {KNOWN_OFFICIAL[best]} domain ({best}) — possible typo-squat.")
    elif best_dist == 0:
        pass  # handled above (exact match)

    # --- brand name inside a different domain ---------------------------------
    # e.g. uniswap-claim-free.xyz: the brand is real, the domain is not.
    for known, name in KNOWN_OFFICIAL.items():
        brand = known.split(".")[0]
        if len(brand) >= 4 and brand in reg.replace("-", "") and reg != known:
            flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                     f"the real site is {known}.")
            break

    # --- suspicious keyword patterns in host/path ---------------------------
    hay = (host + " " + parsed.path).lower()
    if ("airdrop" in hay or "claim" in hay) and ("free" in hay or "giveaway" in hay):
        flag(5, "Link leans on 'free / giveaway' wording around an airdrop claim.")
    if host.count(".") >= 3:
        flag(5, "Unusually deep subdomain chain — often used to fake a trusted brand.")

    # --- redirect chain ------------------------------------------------------
    try:
        r = requests.get(url, headers=UA, timeout=TIMEOUT, stream=True, allow_redirects=True)
        r.close()
        hops = [h.url for h in r.history] + [r.url]
        final_host = (urlparse(r.url).hostname or "").lower()
        if len(r.history) > 3:
            flag(5, f"Long redirect chain ({len(r.history)} hops).")
        if final_host and final_host != host:
            flag(20, f"Redirects to a different domain: {final_host}.")
            notes.append(f"Redirect path: {' -> '.join(hops)}")
    except Exception:
        notes.append("Could not follow the link (unreachable or blocked) — "
                     "an airdrop link that does not resolve is itself a warning sign.")
        flag(10, "Link did not resolve / could not be reached.")

    # --- domain age -----------------------------------------------------------
    age = domain_age_days(host)
    if age is None:
        notes.append("Domain age could not be checked (RDAP unreachable from here).")
    elif age < 30:
        flag(25, f"Domain was registered only {age} days ago — brand-new domains are the #1 airdrop-scam signal.")
    elif age < 90:
        flag(15, f"Domain is only {age} days old.")
    elif age < 365:
        flag(5, f"Domain is {age} days old (less than a year).")
    else:
        notes.append(f"Domain is {age} days old.")

    level = "HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW")
    return {"target": url, "host": host, "score": score, "level": level,
            "flags": flags, "notes": notes,
            "verdict": "trusted" if score == 0 and not flags else ("risky" if level == "HIGH" else "caution")}


# ---------------------------------------------------------------------------
# Contract mode
# ---------------------------------------------------------------------------
def check_contract(address, chain="ethereum"):
    address = address.strip()
    flags = []
    notes = []
    score = 0
    info = {}

    def flag(points, message):
        nonlocal score
        flags.append((points, message))
        score += points

    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        return {"target": address, "error": "Not a valid EVM address (expected 0x + 40 hex chars)."}

    if chain != "ethereum":
        notes.append("Only Ethereum mainnet is supported in v1.0 — other chains will be checked against Ethereum data.")
        chain = "ethereum"

    # --- is it even a contract? ----------------------------------------------
    code = rpc_call("eth_getCode", [address, "latest"])
    if code is None:
        notes.append("Could not reach a public Ethereum node — bytecode check skipped.")
    elif code in ("0x", "0x0", ""):
        flag(30, "This address has NO contract code — it is a normal wallet (EOA), not a token contract.")
        return {"target": address, "score": score, "level": "HIGH", "flags": flags,
                "notes": notes, "verdict": "risky",
                "info": {"is_contract": False}}
    info["is_contract"] = True

    # --- source verification (Sourcify + Blockscout) --------------------------
    src = fetch_json(f"{SOURCIFY_API}/1/{address}")
    sourcify_verified = bool(src and src.get("match") in ("match", "partial"))
    addr = fetch_json(f"{BLOCKSCOUT_API}/addresses/{address}")
    blockscout_verified = bool(addr and addr.get("is_verified"))
    info["sourcify_verified"] = sourcify_verified
    info["blockscout_verified"] = blockscout_verified
    if sourcify_verified or blockscout_verified:
        notes.append("Contract source is verified — you can read what the code actually does.")
    else:
        flag(30, "Contract source is NOT verified anywhere — nobody can audit what it really does.")

    # --- ABI: dangerous functions (follow proxies to the implementation) ------
    # A proxy's own ABI is just admin/upgrade functions; the real token logic
    # (mint, blacklist, ...) lives in the implementation contract.
    abi = None
    impl_addr = None
    sc = fetch_json(f"{BLOCKSCOUT_API}/smart-contracts/{address}")
    if sc:
        impls = sc.get("implementations") or []
        if impls:
            impl_addr = impls[0].get("address_hash")
        if sc.get("proxy_type"):
            info["proxy_type"] = sc["proxy_type"]
    if impl_addr:
        info["proxy_implementation"] = impl_addr
        flag(10, f"Upgradeable proxy — logic lives at {impl_addr} and can be swapped by whoever controls the proxy.")
        impl_sc = fetch_json(f"{BLOCKSCOUT_API}/smart-contracts/{impl_addr}")
        if impl_sc and impl_sc.get("abi"):
            abi = impl_sc["abi"]
    if abi is None and sc and sc.get("abi"):
        abi = sc["abi"]
    if abi:
        names = {f.get("name") for f in abi if isinstance(f, dict) and f.get("type") == "function"}
        found = {}
        for fn, (desc, pts) in DANGEROUS_FUNCTIONS.items():
            if fn in names:
                found[fn] = desc
                if pts:
                    flag(pts, f"Exposes {fn}() — {desc}.")
        info["dangerous_functions"] = found
        if "owner" in names:
            info["has_owner_function"] = True
        if not found:
            notes.append("No dangerous admin functions found in the ABI.")
    else:
        notes.append("Could not fetch the ABI — function scan skipped (contract may be unverified).")

    # --- owner (live eth_call) -------------------------------------------------
    owner_raw = rpc_call("eth_call", [{"to": address, "data": OWNER_SELECTOR}, "latest"])
    if owner_raw and len(owner_raw) >= 42:
        owner = "0x" + owner_raw[-40:]
        info["owner"] = owner
        if owner.lower() == ZERO_ADDRESS.lower():
            notes.append("Ownership appears renounced (owner is the zero address).")
        else:
            flag(10, f"Contract still has an owner: {owner} — that wallet controls the admin functions above.")
    elif info.get("has_owner_function"):
        notes.append("owner() exists in the ABI but the live call failed — assume an owner exists.")

    # --- upgradeable proxy? (fallback: raw storage slots, EIP-1967 + legacy) --
    if not impl_addr:
        for slot in (IMPL_SLOT, ZOS_IMPL_SLOT):
            impl = rpc_call("eth_getStorageAt", [address, slot, "latest"])
            if impl and impl != "0x" + "0" * 64:
                impl_addr = "0x" + impl[-40:]
                info["proxy_implementation"] = impl_addr
                flag(10, f"Upgradeable proxy — logic lives at {impl_addr} and can be swapped by whoever controls the proxy.")
                break

    # --- holder concentration ----------------------------------------------------
    token = fetch_json(f"{BLOCKSCOUT_API}/tokens/{address}")
    holders = fetch_json(f"{BLOCKSCOUT_API}/tokens/{address}/holders")
    if token and holders and holders.get("items"):
        try:
            supply = int(token.get("total_supply", "0"))
            top = holders["items"]
            top1 = int(top[0].get("value", "0"))
            top10 = sum(int(h.get("value", "0")) for h in top[:10])
            if supply > 0:
                p1, p10 = top1 / supply * 100, top10 / supply * 100
                info["top_holder_pct"] = round(p1, 2)
                info["top10_holders_pct"] = round(p10, 2)
                if p1 > 50:
                    flag(20, f"One wallet holds {p1:.1f}% of the supply — it can dump on everyone.")
                elif p1 > 20:
                    flag(10, f"Top holder owns {p1:.1f}% of the supply.")
                if p10 > 80:
                    flag(10, f"Top 10 wallets hold {p10:.1f}% of the supply — very concentrated.")
        except (ValueError, TypeError, KeyError):
            pass
    else:
        notes.append("Holder data unavailable (token may not be indexed as an ERC-20).")

    level = "HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW")
    return {"target": address, "score": score, "level": level, "flags": flags,
            "notes": notes, "verdict": "risky" if level == "HIGH" else "caution",
            "info": info}


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
SAFETY_GUIDANCE = [
    "NEVER share your seed phrase or private key — no real airdrop ever asks for them.",
    "NEVER sign a blind transaction. If a site asks you to sign and you cannot read what it does, close the tab.",
    "Verify the link from the project's official X / Discord / docs — not from a random reply or DM.",
    "A low score here is not a guarantee of safety. Heuristics catch common scams, not all of them.",
    "When in doubt, use a fresh burner wallet with almost no funds for airdrop claims.",
]


def print_report(result, as_json=False):
    if as_json:
        print(json.dumps(result, indent=2))
        return
    if "error" in result:
        print(f"\n[!] {result['error']}\n")
        return
    print(f"\nTarget : {result['target']}")
    print(f"Score  : {result['score']}  ->  {result['level']}")
    if result.get("info"):
        for k, v in result["info"].items():
            if isinstance(v, dict):
                if v:
                    print(f"{k}:")
                    for fk, fv in v.items():
                        print(f"  - {fk}(): {fv}")
            else:
                print(f"{k}: {v}")
    if result["flags"]:
        print("\nRed flags:")
        for pts, msg in result["flags"]:
            print(f"  [+{pts}] {msg}")
    else:
        print("\nRed flags: none found.")
    if result.get("notes"):
        print("\nNotes:")
        for n in result["notes"]:
            print(f"  - {n}")
    print("\nSafety reminders:")
    for g in SAFETY_GUIDANCE:
        print(f"  * {g}")
    print()


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="airdrop_checker.py",
        description="Heuristic risk checker for airdrop links and token contracts. "
                    "Read-only: never asks for private keys, seed phrases, or signatures.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--url", metavar="URL", help="check an airdrop/claim link")
    g.add_argument("--contract", metavar="ADDRESS", help="check an EVM contract address")
    p.add_argument("--chain", default="ethereum",
                   help="chain for --contract (v1.0 supports ethereum only)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = p.parse_args(argv)

    try:
        if args.url:
            result = check_url(args.url)
        else:
            result = check_contract(args.contract, args.chain)
    except KeyboardInterrupt:
        print("\nAborted.")
        return 130
    print_report(result, as_json=args.json)
    return 0 if "error" not in result else 2


if __name__ == "__main__":
    sys.exit(main())
