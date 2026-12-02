# airdrop-safety-checker

Check an airdrop link or a token contract for common scam red flags — before you click, connect, or sign anything.

Read-only by design: this tool never asks for your private key, seed phrase, wallet connection, or a signature. It only reads public information.

## What it checks

**Link mode (`--url`)**
- Suspicious TLDs (`.xyz`, `.top`, `.click`, …) that phishing uses far more than average
- Homograph / lookalike domains — punycode (`xn--`) and Cyrillic/Greek letters pretending to be Latin ones
- Typo-squatting: is the domain one or two characters away from a known official site (Uniswap, Aave, MetaMask, Binance, …)?
- URL shorteners hiding the real destination
- Redirect chains that land on a different domain
- Domain age via RDAP (brand-new domains are the #1 airdrop-scam signal)
- Plain HTTP, raw IP addresses, deep subdomain chains

**Contract mode (`--contract`)**
- Is the source code verified (Sourcify + Blockscout)?
- Does it expose dangerous admin functions — `mint`, `blacklist`, `pause`, `setFee`/`setTax`, …?
- Does it still have an owner, and who is it (live `owner()` call)?
- Is it an upgradeable proxy (logic can be swapped later)?
- Holder concentration — does one wallet own most of the supply?

Each finding adds points to a risk score: **0–24 LOW, 25–49 MEDIUM, 50+ HIGH**.

## Install

You need Python 3.10+.

```bash
git clone https://github.com/shrullxander/airdrop-safety-checker.git
cd airdrop-safety-checker
pip install -r requirements.txt
```

Or just grab `airdrop_checker.py` — that single file is the whole tool (only needs `requests`).

## Usage

```bash
# Check an airdrop link
python3 airdrop_checker.py --url https://uniswap.org
python3 airdrop_checker.py --url https://uniswap-claim-free.xyz

# Check a token contract (Ethereum mainnet)
python3 airdrop_checker.py --contract 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48

# Machine-readable output
python3 airdrop_checker.py --url https://example.com --json
```

## Honest limits

Heuristics catch **common** scams, not all of them. A LOW score is not a guarantee that something is safe:

- A scammer can buy an old domain, verify a contract, or copy a legit token's code.
- Some legit projects have centralised controls by design — USDC, for example, has `mint`, `blacklist` and `pause` because it is a fiat-backed stablecoin. The tool flags the *capability*; you decide whether it fits the project.
- Domain age depends on RDAP, which some networks block — when it cannot be checked the tool says so instead of guessing.
- This tool cannot detect honeypots or malicious logic hidden in verified source code. If you cannot read Solidity, treat any contract you do not recognise as untrusted.

Rules that never change, whatever the score says:

1. **Never share your seed phrase or private key** — no real airdrop ever asks for them.
2. **Never sign a blind transaction.** If you cannot read what a signature does, close the tab.
3. **Verify the link from the project's official X / Discord / docs** — not from a random reply or DM.
4. When in doubt, use a fresh burner wallet with almost no funds for airdrop claims.

## License

MIT — see [LICENSE](LICENSE).
