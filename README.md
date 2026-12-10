# airdrop-safety-checker

Check an airdrop link or a token contract for common scam red flags — before you click, connect, or sign anything.

Read-only by design: this tool never asks for your private key, seed phrase, wallet connection, or a signature. It only reads public information.

## What it checks

**Link mode (`--url`)**
- Suspicious TLDs (`.xyz`, `.top`, `.click`, `.shop`, `.cfd`, `.xin`, …) that phishing uses far more than average
- Homograph / lookalike domains — punycode (`xn--`) and Cyrillic/Greek letters pretending to be Latin ones
- Typo-squatting: is the domain one or two characters away from a known official site (Uniswap, Aave, MetaMask, Binance, Chainlink, Base, Sui, TON, pump.fun, Ethereum, Bitcoin, … — 625 official domains as of v1.1.0)?
- Brand name used inside a different domain (`uniswap-claim-free.xyz`, `jupiter-claim.ag`, `uniswapclaim.xyz`, `ensairdrop.com`) or as a subdomain of one (`uniswap.org.evil.com`) — the brand is real, the domain is not. The check uses the project's real name as well as its domain label, so it also catches Jupiter (`jup.ag`) and ENS (`ens.domains`); short brands only match as a whole token, so `consensus.xyz` is not flagged for "ens". A brand glued to a scam word with no separator (`uniswapclaim`, `ensairdrop`) is flagged too — including when the glue sits in a subdomain (`uniswapclaim.evil.com`) — but a brand inside an ordinary word is not, so `python.org`, `database.com` and `lenscrafters.com` no longer false-positive.
- Domain parsing that understands two-label public suffixes (`uniswap.co.uk` is Uniswap's brand on a different domain, not `co.uk`)
- URL shorteners hiding the real destination
- Redirect chains that land on a different domain (a shortener redirecting is expected, so it is noted, not double-scored; a redirect that stays inside the same domain, e.g. `example.com` → `www.example.com`, is noted, not flagged)
- Domain age via RDAP (brand-new domains are the #1 airdrop-scam signal); a registry answering "not found" is reported as unregistered, not as "unknown"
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
- Domain age depends on RDAP, which some networks block — when it cannot be checked the tool says so instead of guessing. It tries the IANA bootstrap (`rdap.org`) first, then the registry directly (Verisign for `.com`/`.net`, CentralNic for `.xyz` and friends). Two registry limits remain from testing: `.org` RDAP (Public Interest Registry) answers 403 "request blocked" from some VMs, and `.uk` RDAP (Nominet) rate-limits some IPs with 429 — so `.org`/`.uk` ages often stay unknown. Raw WHOIS (port 43) is not a fallback: sandboxed environments typically block non-HTTP TCP.
- For short links the tool flags the shortener and shows where it resolves to, but does not score the final destination — expand the link yourself before trusting it.
- This tool cannot detect honeypots or malicious logic hidden in verified source code. If you cannot read Solidity, treat any contract you do not recognise as untrusted.

Rules that never change, whatever the score says:

1. **Never share your seed phrase or private key** — no real airdrop ever asks for them.
2. **Never sign a blind transaction.** If you cannot read what a signature does, close the tab.
3. **Verify the link from the project's official X / Discord / docs** — not from a random reply or DM.
4. When in doubt, use a fresh burner wallet with almost no funds for airdrop claims.

## Changelog

**v1.1.0** (2026-12-10) — domains + patterns + glued-brand evasion fix:
- Known official domains extended from 550 to 625: Sonic, MANTRA, XDC Network, Merlin Chain, BounceBit, Nibiru, Neutron, Juno, Astroport, Gravity, Tempo, Avalanche (both avalanche.network and avalanche.com), TRON, Polkadot, Aptos, Stake DAO, Badger (both badger.finance and badger.com), Ajna, Superstate (both superstate.co and superstate.com), Resolv, Sperax, Yala, TAC, OpenOcean, Cash App, Bebop, Enso, THENA, Ramses, Vooi, Symmio, Sushi, DODO, Variational, Livepeer, Ocean Protocol, Fetch.ai, Helium, Band Protocol, DIA, Chronicle, SingularityNET, Hivemapper, OmniFlix, Cudos, Desmos, Zapper, Router Protocol, Magpie, Symbiosis, Quicksilver, CoolWallet, SecuX, ELLIPAL, BitBox, Blockstream, KeepKey, Muun, Phoenix Wallet, ACINQ, Breez, Zeus, Alby, Phantom, eToro, Robinhood, Webull, WOO X, Backpack Exchange, The Sandbox, ApeCoin, Yuga Labs, SlowMist, Blockaid. Every addition also extends typo-squat and brand-abuse coverage. Deliberately NOT added: saga.xyz / usual.money / arcus.xyz / rhino.fi / plasma.to / meson.fi / babylonchain.io / mellow.finance / stride.zone / persistence.one — each one's .com twin is a real or unverifiable site sharing the brand word — and io.net / de.fi — their first label ("io"/"de") is a TLD token, so adding them would flag every .io / .de domain as brand abuse.
- Suspicious TLDs extended from 137 to 153: `.discount`, `.promo`, `.porn`, `.rip`, `.delivery`, `.events`, `.expert`, `.flights`, `.fund`, `.gifts`, `.news`, `.pet`, `.tax`, `.tips`, `.tours`, `.voyage` — cheap bulk-registration TLDs that recur in 2026 phishing/giveaway reports. `.zone`/`.network` deliberately not added — major legitimate namespaces and home to real crypto projects.
- New scam words for the glued-brand check: `validate`, `validation`, `authenticate`, `auth`, `sign`, `signature`, `bind`, `linking`, `check`, `checking`, `claiming`, `airdrops`, `giveaways`, `drops`, `faucet`, `testnet`, `mainnet`, `withdraw`, `withdrawal`, `payout` — the wording airdrop/wallet scams now use for fake verification, sign-in and payout claim pages (`uniswapvalidate.com`, `ensauthenticate.com`, `uniswapbind.com`, `uniswapcheck.com`, `uniswapclaiming.com`, `ensairdrops.xyz`, `uniswapfaucet.xyz`, `uniswaptestnet.com`, `enswithdraw.com`, `uniswapwithdrawal.xyz`, `enspayout.com` are now caught).
- Bug fix: the glued-brand check required the remainder to be EXACTLY a scam word, so one junk character defeated it — `uniswapxclaim.evil-example.com` scored LOW (10) while `uniswapclaim.xyz` was caught. A remainder that starts or ends with a 4+ letter scam word with at most 2 junk characters on the other side (`xclaim`, `claim1`, `2xairdrop`) now counts too; the pinned false positives (`python.org`, `database.com`, `consensus.xyz`, `lenscrafters.com`, `scrolling.com`, `blurt.blog`, `baseswap.xyz`) still get no brand points.
- Brand collisions extended with 16 entries, all verified live 2026-12-10: `sonic.com` (Sonic ISP), `zapper.com` (Zapper payments), `aptos.com` (Aptos POS), `backpack.com` (BackPack travel), `polkadot.com` (Polkadot messaging), `fetch.com` (Fetch Rewards), `dia.com` (Dia & Co), `tac.com` (Schneider TAC), `tron.com` (TRON Secure Email), `juno.com` (Juno ISP), `cash.com` (Cash loans), `cashapp.com` (Cash App's alternate domain), `quicksilver.com` (Quicksilver Software), `enso.com` (Stora Enso), `gravity.com` (Gravity), `desmos.com` (Desmos Studio) — the real sites stay LOW/caution, never trusted, while the same brand on any other domain is still flagged.
- Correction: `polkadot.com` was listed as Polkadot's official domain since v1.0.5, but a live check shows it is a different company ("Polkadot — Private messaging and payments"), not the Polkadot network (`polkadot.network`). It is removed from the official list and moved to `BRAND_COLLISIONS`, so the real messaging site is no longer wrongly trusted. Phoenix Wallet's site `phoenix.acinq.co` is a subdomain, not a registrable domain, so `acinq.co` (ACINQ) is listed as official too and `phoenix.acinq.co` is trusted as its subdomain.
- Test suite extended 62 → 69 tests: new official domains, new TLDs, new typo-squat variants, glued-brand tests for the new scam words, regression tests for both sides of the junk-separator fix, and the new brand collisions.

**v1.0.9** (2026-12-09) — domains + patterns + brand-collision fix:
- Known official domains extended from 471 to 550: Kaspa, XRPL, Ripple, Stellar, Internet Computer, Ravencoin, DigiByte, Bitcoin Cash, Nimiq, Oasys, peaq, Shardeum, Manta, eCash, Golem, Superfluid, Sablier, Prisma Finance, Gravita, Tokemak, Redacted, DeFi Saver, Instadapp, Snowtrace, Solana FM, Solana Beach, CeloScan, FTMScan, LineaScan, BlastScan, ScrollScan, BeraScan, SonicScan, Helius, Syndica, WormholeScan, growthepie, Prime Intellect, Nous Research, Allora, Humanity Protocol, Level USD, Fuzzland, OtterSec, CodeHawks, Cyfrin, Runtime Verification, Hexens, MixBytes, ABDK, Dedaub, BlockSec, GoPlus Security, Scam Sniffer, Revoke.cash, Forta, Ambire, Blocto, MathWallet, TokenPocket, GridPlus, Keystone Wallet, D'CENT, HitBTC, EXMO, LATOKEN, ZB, CoinMetro, BTCC, Gods Unchained, Splinterlands, Illuvium, Treasure, SudoSwap, NFTX, SimpleHash, POAP, Nouns. Every addition also extends typo-squat and brand-abuse coverage.
- Suspicious TLDs extended from 121 to 137: `.tube`, `.video`, `.audio`, `.photo`, `.photos`, `.directory`, `.enterprises`, `.holdings`, `.ventures`, `.bet`, `.casino`, `.poker`, `.xxx`, `.sale`, `.deals`, `.games` — cheap bulk-registration / high-abuse-share TLDs that recur in 2026 phishing reports. `.domains` deliberately not added — it is the home of ens.domains, a known official domain here.
- New scam words for the glued-brand check: `kyc`, `verification`, `secure`, `update`, `restore`, `recover`, `recovery`, `sync`, `import`, `backup`, `seed`, `phrase`, `unlock`, `activate`, `confirm`, `approve`, `gas`, `refund`, `compensation`, `insurance`, `vote`, `governance`, `delegate`, `stake` — the wording airdrop/wallet scams now use for fake wallet-verification, seed-phrase-phishing and fake-governance claim pages (`uniswapkyc.com`, `ensverification.xyz`, `basesync.app`, `metamaskimport.com`, `uniswapbackup.xyz`, `jupiterseed.com`, `uniswapvote.com`, `basegovernance.app` are now caught).
- Bug fix: the whole-token brand rule false-positived on well-known unrelated companies that share a short brand word — `sky.com` (Sky Group) scored HIGH (50), `ink.com` HIGH (50), and `plume.com` (Plume WiFi), `mode.com` (Mode Analytics), `tempo.com` (Tempo), `b3.com` (B3), `celo.com` (CELO), `ondo.com` (ONDO socks), `katana.com` (Katana), `sophon.com` (SOPHON) MEDIUM (30) as brand abuse; `sky.com`/`ink.com`/`sui.com` also picked up a spurious typo-squat flag for sitting 2 edits from `okx.com`/`ankr.com`/`sui.io`. A `BRAND_COLLISIONS` list now exempts only the colliding brand word on those registrable domains (plus `stellar.com`, `manta.com`, `revoke.com`, `forta.com` for the new v1.0.9 brands) — the same brand on any other domain (`sky-claim.com`), a different brand in a subdomain (`uniswap.sky.com`), and a real lookalike of the crypto brand (`skyy.money`) are all still flagged, and the exempted domains themselves stay LOW/caution, never trusted.
- Test suite extended 57 → 62 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.9 domains, glued-brand tests for the new scam words, and regression tests for both sides of the brand-collision fix.

**v1.0.8** (2026-12-09) — domains + patterns + backslash-authority fix:
- Known official domains extended from 400 to 471: Story Protocol, Quai Network, Aleo, Aztec, Mina Protocol, Stacks, Nervos, Conflux, Kaia, Core DAO, B3, Zircuit, Fluid, Moonwell, ZeroLend, Ionic, Kinetix, SauceSwap, Helix, ApeX Protocol, GRVT, Paradex, Extended Exchange, Lighter, Bitcoin.com, BitoPro, MAX Exchange, BTSE, ProBit, Deepcoin, Okto, Sequence Wallet, Privy, Dynamic, Magic Link, Web3Auth, Supra, Everclear, Hyperlane, Omni Network, Union, Polymer, Nosana, Fluence, Spheron, Storj, Sia, Sound, Audius, Paragraph, Orb, Phaver, Decentraland, Sherlock, Code4rena, Cantina, Secure3, VeriChains, ChainSecurity, Zellic, Spearbit, Reserve Protocol, Gyro, Agora, Mountain Protocol, M0, Tally, Boardroom, DAODAO, Aragon, Colony. Every addition also extends typo-squat and brand-abuse coverage. Deliberately NOT added: hey.xyz — the "hey" brand would false-positive on hey.com, a real email service.
- Suspicious TLDs extended from 109 to 121: `.systems`, `.global`, `.international`, `.homes`, `.city`, `.earth`, `.center`, `.company`, `.group`, `.team`, `.pub`, `.life` — cheap bulk-registration TLDs that recur in 2026 phishing reports. `.zone` deliberately not added — high abuse counts but also the home of legit crypto projects (osmosis.zone, stargaze.zone, penumbra.zone, daodao.zone are known official domains here).
- New scam words for the glued-brand check: `sweepstakes`, `raffle`, `lottery`, `jackpot`, `winner`, `winners`, `selected`, `exclusive`, `limited`, `urgent`, `migrate`, `migration`, `upgrade` — the wording airdrop scams now use for fake lottery / winner / migration / upgrade claim pages (`uniswapsweepstakes.com`, `ensraffle.com`, `baselottery.com`, `uniswapjackpot.xyz`, `jupiterwinner.com`, `uniswapmigrate.com`, `metamaskupgrade.com` are now caught).
- Bug fix: browsers treat `\` as `/` in http(s) URLs (WHATWG URL spec) and strip tab / LF / CR from the URL, but `urlparse()` does neither — so `https://evil.com\@uniswap.org/` parsed with hostname `uniswap.org` and scored TRUSTED (0), while a browser actually visits `evil.com`. The URL is now normalized the way a browser would before parsing, so the host checked is the host a browser would visit; the reverse direction (`https://uniswap.org\@evil.com/`) really does go to uniswap.org, so it stays trusted.
- Test suite extended 52 → 57 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.8 domains, glued-brand tests for the new scam words, and regression tests for both sides of the backslash fix.

**v1.0.7** (2026-12-08) — domains + patterns + subdomain brand fix:
- Known official domains extended from 322 to 400: BNB Chain, Initia, Somnia, Plume, Ink, Unichain, Katana, Tempo, Arc, Rise Chain, Hemi, Nillion, BOB, Lisk, Celo, Mode, Sophon, XDC, Kujira, Stargaze, Agoric, Penumbra, Evmos, Canto, Centrifuge, Goldfinch, TrueFi, Clearpool, Lifinity, Saros, marginfi, Solend, Zeta Markets, Flash Trade, Adrena, Perpetual Protocol, Gains Network, MUX Protocol, Lyra, Dopex, Electrum, Sparrow Wallet, BlueWallet, Wasabi Wallet, Mycelium, Atomic Wallet, Coinomi, Guarda, Enjin, Coin98, Bitget Wallet, Sender Wallet, DigiFinex, Bitrue, AscendEX, Bitvavo, CEX.IO, Paxful, CoinSpot, Swyftx, Coins.ph, Bit2Me, Kaiko, Amberdata, Coin Metrics, Moralis, Chainstack, Lava Network, Pocket Network, SubQuery, DappRadar, CryptoRank, Bittensor, Render, Akash, Grass, Avail, Gensyn. Every addition also extends typo-squat and brand-abuse coverage. Deliberately NOT added: io.net — its label "io" is a TLD, so every .io domain would false-positive as io.net brand abuse.
- Suspicious TLDs extended from 97 to 109: `.guru`, `.ninja`, `.rocks`, `.cool`, `.today`, `.email`, `.agency`, `.cheap`, `.download`, `.sucks`, `.fail`, `.wtf` — cheap bulk-registration TLDs that recur in 2026 phishing reports. `.network` deliberately not added — high abuse counts but also the home of many legit crypto projects.
- New scam words for the glued-brand check: `spin`, `wheel`, `vault`, `bridge`, `early`, `access`, `register`, `support` — the wording airdrop scams now use for fake spin-wheel / vault / bridge / early-access claim pages (`uniswapspin.xyz`, `jupiterwheel.com`, `ensvault.xyz`, `uniswapbridge.com`, `baseearly.app`, `uniswapaccess.com`, `ensregister.xyz`, `metamasksupport.com` are now caught). `swap` deliberately not added — a brand glued to "swap" (`baseswap`) is also a real DEX naming pattern.
- Bug fix: the glued-brand check only scanned tokens of the registrable domain, never subdomain labels — so `uniswapclaim.evil.com` scored LOW (10) while the same glue on `uniswapclaim.xyz` was caught, and a scammer only had to move the glue into a subdomain to slip through. The check now runs over registrable-domain tokens AND subdomain labels; a brand glued to a non-scam word in a subdomain (`uniswapdocs.example.com`) is still not flagged.
- Test suite extended 47 → 52 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.7 domains, glued-brand tests for the new scam words, and regression tests for both sides of the subdomain brand fix.

**v1.0.6** (2026-12-07) — domains + patterns + redirect fix:
- Known official domains extended from 244 to 322: Fantom, Moonbeam, Astar, Kava, Cronos, IoTeX, Harmony, MultiversX, Neo, Waves, Zilliqa, VeChain, Theta, Chiliz, IOTA, Oasis, Secret Network, Immutable, Ronin, SKALE, Euler, Spark, Silo, Radiant Capital, Venus, BENQI, Trader Joe, Pangolin, ApeSwap, BiSwap, WOOFi, Vertex, Notional, OlympusDAO, Coinone, Korbit, bitbank, Bitso, Luno, ZebPay, WazirX, CoinDCX, Bitkub, Indodax, Glassnode, CryptoCompare, Santiment, IntoTheBlock, Chainalysis, Elliptic, TRM Labs, Goldsky, Covalent, Ankr, Relay, Socket, Connext, LooksRare, X2Y2, Layer3, RabbitHole, Guild, Axie Infinity, USDD, Angle, First Digital, Trail of Bits, Quantstamp, Hacken, SlowMist, PeckShield, Immunefi, OneKey, SafePal, SubWallet, Talisman, Nova Wallet, imToken. Every addition also extends typo-squat and brand-abuse coverage.
- Suspicious TLDs extended from 89 to 97: `.best`, `.plus`, `.ooo`, `.red`, `.blue`, `.pink`, `.black`, `.gold` — cheap bulk-registration TLDs that recur in abuse feeds (`.ooo` is in Apache SpamAssassin's suspicious-TLD rules).
- New scam words for the glued-brand check: `waitlist`, `whitelist`, `quest`, `quests`, `lucky`, `staking`, `tasks` — the wording airdrop scams now use for fake allowlist / task / staking claim pages (`uniswapwaitlist.com`, `jupiterwhitelist.xyz`, `ensquest.com`, `basequests.app`, `uniswaplucky.xyz`, `jupiterstaking.com`, `enstasks.xyz` are now caught).
- Bug fix: the redirect check compared full hosts, so a normal www/app redirect (`example.com` → `www.example.com`) scored +20 "Redirects to a different domain" even though it never leaves the domain. It now compares registrable domains: a redirect inside the same domain is noted, not flagged, while a hop to a genuinely different registrable domain still scores +20.
- Test suite extended 41 → 47 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.6 domains, glued-brand tests for the new scam words, and regression tests for both sides of the redirect fix.

**v1.0.5** (2026-12-06) — domains + patterns + homograph fix:
- Known official domains extended from 176 to 244: Ethereum, Bitcoin, Dogecoin, Litecoin, Monero, Zcash, Cardano, Polkadot, Kusama, Hedera, Algorand, Flow, Tezos, Sei, Injective, ZetaChain, Flare, Metis, Tether, Circle, Paxos, Yearn, Convex, Aura, Beefy, Liquity, Alchemix, Maple, Gearbox, Aevo, Camelot, QuickSwap, SpookySwap, Celer, Axelar, Rango, Hashflow, CertiK, OpenZeppelin, ConsenSys, Hardhat, Blockscout, Tenderly, QuickNode, thirdweb, Metaplex, Meteora, Step Finance, Switchboard, Dymension, Unstoppable Domains, SPACE ID, Warpcast, Braavos, Blockchain.com, Coincheck, bitFlyer, Poloniex, Rarible, SuperRare, Art Blocks, Mirror, Gnosis, Gitcoin, Flashbots, Arweave, Filecoin, Flipside. Every addition also extends typo-squat and brand-abuse coverage.
- Suspicious TLDs extended from 81 to 89: `.tattoo`, `.guide`, `.services`, `.solutions`, `.support` (fake-support and giveaway pages), `.gdn`, `.run`, `.wang` (high-volume cheap registrations in spam feeds). `.to` deliberately not added — high abuse counts but also the home of legit short domains (across.to is itself a known official domain here).
- New scam words for the glued-brand check: `season`, `phase`, `round`, `points`, `checker` — the wording airdrop scams now use for a fake "season 2 / phase 2" claim page (`uniswapseason.xyz`, `basepoints.app`, `jupiterphase.com`, `ensround.xyz`, `uniswapchecker.com` are now caught).
- Bug fix: the Cyrillic/Greek lookalike check was an `elif` after the non-ASCII branch, so it could never fire — every Cyrillic/Greek letter is non-ASCII and took the first branch, and the specific "lookalike letters (homograph attack)" message was dead code. The check now runs inside that branch: a Cyrillic/Greek lookalike gets the specific message, other non-ASCII or punycode hosts get the generic one (same +40 either way). One-character brand labels are now skipped in the brand check, so adding `z.cash` does not flag `z.com` as Zcash abuse — the "zcash" name brand still protects `zcash-claim.com`.
- Test suite extended 35 → 41 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.5 domains (including the classic `etherium.org`), glued-brand tests for the new scam words, and regression tests for the homograph message and the single-character brand guard.

**v1.0.4** (2026-12-05) — domains + patterns + verdict fix:
- Known official domains extended from 136 to 176: Portal, Mayan, Allbridge, Synapse, Hop, LI.FI, Jumper, Bungee, Squid, Orbiter, Velodrome, Aerodrome, CoW Swap, ParaSwap, KyberSwap, Odos, Matcha, 0x, DeFiLlama, L2BEAT, RedStone, API3, Messari, Token Terminal, Bubblemaps, DEXTools, Exodus, Keplr, Leap Wallet, UniSat, Xverse, Argent, Rainbow, Tangem, Deribit, BitMEX, Phemex, LBank, WhiteBIT, Bitpanda. Every addition also extends typo-squat and brand-abuse coverage.
- Suspicious TLDs extended from 76 to 81: `.pics` (24 phishing domains, OCODATA 26 Nov 2026), `.help` and `.world` (17 toll-scam-text domains each in the same 30-day set), `.luxe` (highest abuse share, Q-Feeds Dec 2026 snapshot), `.cloud` (217 new malicious domains in 30 days, Q-Feeds Dec 2026). `.dev` deliberately not added — fake-AI sites sit on it at 4.6x the normal rate, but it is also a major legitimate developer namespace.
- New scam words for the glued-brand check: `snapshot`, `allocation`, `eligible`, `eligibility`, `distribution` — the wording airdrop scams use for a fake allocation page (`uniswapallocation.xyz`, `jupitersnapshot.com`, `enseligible.com` are now caught).
- Bug fix: an unknown domain with no red flags scored 0 and was labelled "trusted" — `https://example.com` came back trusted. Only an exact known-official match is trusted now; a clean unknown domain is "caution" with a note that it still needs verifying from the project's official channels.
- Test suite extended 30 → 35 tests: new official domains, new TLDs, new typo-squat variants against the v1.0.4 domains, glued-brand tests for the new scam words, and a regression test for the verdict bug.

**v1.0.3** (2026-12-04) — domains + patterns + brand-check fix:
- Known official domains extended from 96 to 136: Binance US, MEXC, BitMart, BingX, HTX, CoinEx, Bitstamp, Bitfinex, Upbit, Bithumb, Rocket Pool, Kelp DAO, Karak, Swell, Solayer, Sanctum, pump.fun, TON, World, Soneium, Abstract, MegaETH, Eclipse, Movement, Safe, Zerion, DeBank, Dune, Nansen, Arkham, BscScan, PolygonScan, Arbiscan, BaseScan, Solflare, Backpack, The Graph, Alchemy, Infura, WalletConnect. Every addition also extends typo-squat and brand-abuse coverage.
- Suspicious TLDs extended from 72 to 76: `.beer` (Interisle Phishing Trends Feb–Apr 2026: credential-theft brand impersonation, same ~1-in-5 rate class as `.garden`), `.biz` (top-6 gTLD for phishing counts, Interisle/Cybercrime Information Center 2026), `.asia` (top-6 gTLD for spam in the same data), `.su` (long-documented unregulated ccTLD, frequent phishing/malware host). `.cn`/`.ru`/`.co`/`.me` deliberately not added — high abuse counts but overwhelmingly legitimate registrations.
- Bug fix: the brand-name check matched the brand as a raw substring of the domain, so legit sites false-positived to MEDIUM (30) — `python.org` (Pyth), `database.com` (Base), `lenscrafters.com` (Lens), `scrolling.com` (Scroll), `blurt.blog` (Blur) — while `ensairdrop.com` scored LOW (10) and slipped through because short brands only matched as whole tokens. A brand glued inside one token now counts only when the rest of the token is a scam word (`claim`, `airdrop`, `free`, `giveaway`, …), so `uniswapclaim.xyz` and `ensairdrop.com` are caught and `python.org`/`database.com` are not.
- Test suite extended 26 → 30 tests: new official domains, new TLDs, new typo-squat variants (doubled letter, transposition, one-char-off against the new domains), and regression tests for both sides of the brand-check fix.

**v1.0.2** (2026-12-03) — domains + patterns:
- Known official domains extended from 36 to 96: Chainlink, Avalanche, Polygon, Cosmos, NEAR, Aptos, Sui, Celestia, Base, Blast, Scroll, Mantle, Linea, Taiko, Berachain, Monad, Osmosis, THORChain, Fuel, dYdX, GMX, Compound, MakerDAO, Sky, Frax, Morpho, Ondo, Synthetix, Pyth, Stargate, Across, Jito, Marinade, Kamino, Orca, Drift, Hyperliquid, Renzo, Puffer, Symbiotic, deBridge, Galxe, Zealy, Birdeye, Tensor, Polymarket, Zora, Farcaster, Lens, Rabby, Trust Wallet, Ledger, Trezor, OKX, Bybit, KuCoin, Gate.io, Crypto.com, Gemini, Bitget. Every addition also extends typo-squat coverage.
- Suspicious TLDs extended from 43 to 72: `.shop`, `.link`, `.club`, `.store`, `.space`, `.website`, `.tech`, `.press`, `.host`, `.monster`, `.pro`, `.art`, `.fan`, `.love`, `.wiki`, `.ink`, `.lol`, `.uno`, `.vip`, `.one`, `.bond`, `.casa`, `.pw`, `.cc`, `.cfd`, `.xin`, `.qpon`, `.garden`, `.digital` — grounded in Spamhaus / Interisle abuse rankings (e.g. `.cfd` 17.5% of its zone listed, `.xin` worst per-capita phishing score, `.pro` 1,200 phishing domains per 10k) and aligned with the CentralNic RDAP list already in the code.
- Bug fix: the brand-name check only used the domain's first label and skipped brands under 4 chars, so Jupiter (`jup.ag`) and ENS (`ens.domains`) had no brand protection — `jupiter-claim.ag` and `ens-airdrop.com` scored LOW (10) and slipped through. The check now also uses the project name, and short brands match only as a whole token/label (so `consensus.xyz` is not flagged for "ens").
- New offline test suite: `test_airdrop_checker.py` (26 tests, mocked network) covering the uniswap.org LOW case, typo-squat cases, the USDC contract case, and the Jupiter/ENS regression.

**v1.0.1** — audit fixes:
- Proxy contracts: the implementation is now resolved (Blockscout, then the EIP-1967 / legacy storage slots) *before* the ABI scan, so a proxy Blockscout doesn't list an implementation for no longer has its `mint`/`blacklist`/`pause` silently missed.
- Scoring: a typo-squat is no longer double-counted with the brand-name check (`uniswapp.org` is MEDIUM 45 again, not 65); a shortener redirecting is no longer double-counted with the redirect check (`bit.ly` links score 15 again).
- Domain parsing now understands two-label public suffixes (`uniswap.co.uk` is flagged for using the brand, instead of scoring 0), and the brand check also catches the brand as a subdomain label (`uniswap.org.evil.com`).
- RDAP fallback fixed: Verisign is now queried at the TLD-correct path (`/com/v1/`, `/net/v1/`) instead of `/net/v1/` for every TLD, plus a direct CentralNic fallback for `.xyz` and friends. A registry 404 is now reported as "not registered" instead of "age unknown".
- `--json` output now includes the `safety_reminders` (text output already had them).

## License

MIT — see [LICENSE](LICENSE).
