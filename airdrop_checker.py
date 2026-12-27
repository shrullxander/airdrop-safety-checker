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
from urllib.parse import unquote, urlparse

import requests

VERSION = "1.1.8"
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
    # Added 2026-12-03 (v1.0.2) — more L1s/L2s, DeFi, wallets, CEXs and
    # infra. Every entry below is the project's real official domain; adding
    # one also extends typo-squat coverage, since the distance check runs
    # against the whole list.
    "chain.link": "Chainlink",
    "avax.network": "Avalanche",
    "polygon.technology": "Polygon",
    "cosmos.network": "Cosmos",
    "near.org": "NEAR",
    "aptosfoundation.org": "Aptos",
    "sui.io": "Sui",
    "celestia.org": "Celestia",
    "base.org": "Base",
    "blast.io": "Blast",
    "scroll.io": "Scroll",
    "mantle.xyz": "Mantle",
    "linea.build": "Linea",
    "taiko.xyz": "Taiko",
    "berachain.com": "Berachain",
    "monad.xyz": "Monad",
    "osmosis.zone": "Osmosis",
    "thorchain.org": "THORChain",
    "fuel.network": "Fuel",
    "dydx.trade": "dYdX",
    "gmx.io": "GMX",
    "compound.finance": "Compound",
    "makerdao.com": "MakerDAO",
    "sky.money": "Sky",
    "frax.finance": "Frax",
    "morpho.org": "Morpho",
    "ondo.finance": "Ondo",
    "synthetix.io": "Synthetix",
    "pyth.network": "Pyth",
    "stargate.finance": "Stargate",
    "across.to": "Across",
    "jito.network": "Jito",
    "marinade.finance": "Marinade",
    "kamino.finance": "Kamino",
    "orca.so": "Orca",
    "drift.trade": "Drift",
    "hyperliquid.xyz": "Hyperliquid",
    "renzo.xyz": "Renzo",
    "puffer.fi": "Puffer",
    "symbiotic.fi": "Symbiotic",
    "debridge.finance": "deBridge",
    "galxe.com": "Galxe",
    "zealy.io": "Zealy",
    "birdeye.so": "Birdeye",
    "tensor.trade": "Tensor",
    "polymarket.com": "Polymarket",
    "zora.co": "Zora",
    "farcaster.xyz": "Farcaster",
    "lens.xyz": "Lens",
    "rabby.io": "Rabby",
    "trustwallet.com": "Trust Wallet",
    "ledger.com": "Ledger",
    "trezor.io": "Trezor",
    "okx.com": "OKX",
    "bybit.com": "Bybit",
    "kucoin.com": "KuCoin",
    "gate.io": "Gate.io",
    "crypto.com": "Crypto.com",
    "gemini.com": "Gemini",
    "bitget.com": "Bitget",
    # Added 2026-12-04 (v1.0.3) — more CEXs, staking/LSTs, L1s/L2s,
    # wallets and infra. Every entry below is the project's real official
    # domain (verified from the project's own site/docs); adding one also
    # extends typo-squat and brand-abuse coverage.
    "binance.us": "Binance US",
    "mexc.com": "MEXC",
    "bitmart.com": "BitMart",
    "bingx.com": "BingX",
    "htx.com": "HTX",
    "coinex.com": "CoinEx",
    "bitstamp.net": "Bitstamp",
    "bitfinex.com": "Bitfinex",
    "upbit.com": "Upbit",
    "bithumb.com": "Bithumb",
    "rocketpool.net": "Rocket Pool",
    "kelpdao.xyz": "Kelp DAO",
    "karak.network": "Karak",
    "swellnetwork.io": "Swell",
    "solayer.org": "Solayer",
    "sanctum.so": "Sanctum",
    "pump.fun": "pump.fun",
    "ton.org": "TON",
    "world.org": "World",
    "soneium.org": "Soneium",
    "abstract.xyz": "Abstract",
    "megaeth.com": "MegaETH",
    "eclipse.xyz": "Eclipse",
    "movementnetwork.xyz": "Movement",
    "safe.global": "Safe",
    "zerion.io": "Zerion",
    "debank.com": "DeBank",
    "dune.com": "Dune",
    "nansen.ai": "Nansen",
    "arkhamintelligence.com": "Arkham",
    "bscscan.com": "BscScan",
    "polygonscan.com": "PolygonScan",
    "arbiscan.io": "Arbiscan",
    "basescan.org": "BaseScan",
    "solflare.com": "Solflare",
    "backpack.app": "Backpack",
    "thegraph.com": "The Graph",
    "alchemy.com": "Alchemy",
    "infura.io": "Infura",
    "walletconnect.com": "WalletConnect",
    # Added 2026-12-05 (v1.0.4) — bridges/interop, DEX aggregators,
    # oracles/data, wallets and CEXs. Every entry below is the project's
    # real official domain (verified from the project's own site/docs);
    # adding one also extends typo-squat and brand-abuse coverage.
    "portalbridge.com": "Portal",
    "mayan.finance": "Mayan",
    "allbridge.io": "Allbridge",
    "synapseprotocol.com": "Synapse",
    "hop.exchange": "Hop",
    "li.fi": "LI.FI",
    "jumper.exchange": "Jumper",
    "bungee.exchange": "Bungee",
    "squidrouter.com": "Squid",
    "orbiter.finance": "Orbiter",
    "velodrome.finance": "Velodrome",
    "aerodrome.finance": "Aerodrome",
    "cowswap.exchange": "CoW Swap",
    "paraswap.io": "ParaSwap",
    "kyberswap.com": "KyberSwap",
    "odos.xyz": "Odos",
    "matcha.xyz": "Matcha",
    "0x.org": "0x",
    "defillama.com": "DeFiLlama",
    "l2beat.com": "L2BEAT",
    "redstone.finance": "RedStone",
    "api3.org": "API3",
    "messari.io": "Messari",
    "tokenterminal.com": "Token Terminal",
    "bubblemaps.io": "Bubblemaps",
    "dextools.io": "DEXTools",
    "exodus.com": "Exodus",
    "keplr.app": "Keplr",
    "leapwallet.io": "Leap Wallet",
    "unisat.io": "UniSat",
    "xverse.app": "Xverse",
    "argent.xyz": "Argent",
    "rainbow.me": "Rainbow",
    "tangem.com": "Tangem",
    "deribit.com": "Deribit",
    "bitmex.com": "BitMEX",
    "phemex.com": "Phemex",
    "lbank.com": "LBank",
    "whitebit.com": "WhiteBIT",
    "bitpanda.com": "Bitpanda",
    # Added 2026-12-06 (v1.0.5) — L1s, stablecoins, DeFi, DEX/bridges,
    # security/infra, Solana/new chains, wallets, CEXs, NFT/social,
    # DAOs and storage. Every entry below is the project's real official
    # domain (verified from the project's own site/docs); adding one
    # also extends typo-squat and brand-abuse coverage. (z.cash: its
    # domain label "z" is one character, so the brand check skips it —
    # see the len >= 2 guard there — and only the "zcash" name brand
    # applies.)
    "ethereum.org": "Ethereum",
    "bitcoin.org": "Bitcoin",
    "dogecoin.com": "Dogecoin",
    "litecoin.org": "Litecoin",
    "getmonero.org": "Monero",
    "z.cash": "Zcash",
    "cardano.org": "Cardano",
    # CORRECTION 2026-12-10 (v1.1.0): "polkadot.com" was listed here
    # since v1.0.5 as Polkadot's official domain, but a live check
    # shows it is a different company — "Polkadot - Private messaging
    # and payments" — not the Polkadot network (polkadot.network).
    # It is removed from the official list and moved to
    # BRAND_COLLISIONS, so the real messaging site is no longer
    # wrongly trusted, only exempted from the brand flag.
    "kusama.network": "Kusama",
    "hedera.com": "Hedera",
    "algorand.com": "Algorand",
    "flow.com": "Flow",
    "tezos.com": "Tezos",
    "sei.io": "Sei",
    "injective.com": "Injective",
    "zetachain.com": "ZetaChain",
    "flare.network": "Flare",
    "metis.io": "Metis",
    "tether.to": "Tether",
    "circle.com": "Circle",
    "paxos.com": "Paxos",
    "yearn.fi": "Yearn",
    "convexfinance.com": "Convex",
    "aura.finance": "Aura",
    "beefy.finance": "Beefy",
    "liquity.org": "Liquity",
    "alchemix.fi": "Alchemix",
    "maple.finance": "Maple",
    "gearbox.fi": "Gearbox",
    "aevo.xyz": "Aevo",
    "camelot.exchange": "Camelot",
    "quickswap.exchange": "QuickSwap",
    "spooky.fi": "SpookySwap",
    "celer.network": "Celer",
    "axelar.network": "Axelar",
    "rango.exchange": "Rango",
    "hashflow.com": "Hashflow",
    "certik.com": "CertiK",
    "openzeppelin.com": "OpenZeppelin",
    "consensys.io": "ConsenSys",
    "hardhat.org": "Hardhat",
    "blockscout.com": "Blockscout",
    "tenderly.co": "Tenderly",
    "quicknode.com": "QuickNode",
    "thirdweb.com": "thirdweb",
    "metaplex.com": "Metaplex",
    "meteora.ag": "Meteora",
    "step.finance": "Step Finance",
    "switchboard.xyz": "Switchboard",
    "dymension.xyz": "Dymension",
    "unstoppabledomains.com": "Unstoppable Domains",
    "space.id": "SPACE ID",
    "warpcast.com": "Warpcast",
    "braavos.app": "Braavos",
    "blockchain.com": "Blockchain.com",
    "coincheck.com": "Coincheck",
    "bitflyer.com": "bitFlyer",
    "poloniex.com": "Poloniex",
    "rarible.com": "Rarible",
    "superrare.com": "SuperRare",
    "artblocks.io": "Art Blocks",
    "mirror.xyz": "Mirror",
    "gnosis.io": "Gnosis",
    "gitcoin.co": "Gitcoin",
    "flashbots.net": "Flashbots",
    "arweave.org": "Arweave",
    "filecoin.io": "Filecoin",
    "flipsidecrypto.xyz": "Flipside",
    # Added 2026-12-07 (v1.0.6) — L1s/L2s, DeFi, CEXs, infra/data,
    # bridges, NFT/social/gaming, stablecoins, security and wallets.
    # Every entry below is the project's real official domain (verified
    # from the project's own site/docs); adding one also extends
    # typo-squat and brand-abuse coverage.
    # L1s / L2s
    "fantom.foundation": "Fantom",
    "moonbeam.network": "Moonbeam",
    "astar.network": "Astar",
    "kava.io": "Kava",
    "cronos.org": "Cronos",
    "iotex.io": "IoTeX",
    "harmony.one": "Harmony",
    "multiversx.com": "MultiversX",
    "neo.org": "Neo",
    "waves.tech": "Waves",
    "zilliqa.com": "Zilliqa",
    "vechain.org": "VeChain",
    "theta.tv": "Theta",
    "chiliz.com": "Chiliz",
    "iota.org": "IOTA",
    "oasisprotocol.org": "Oasis",
    "secret.network": "Secret Network",
    "immutable.com": "Immutable",
    "roninchain.com": "Ronin",
    "skale.space": "SKALE",
    # DeFi
    "euler.finance": "Euler",
    "spark.fi": "Spark",
    "silo.finance": "Silo",
    "radiant.capital": "Radiant Capital",
    "venus.io": "Venus",
    "benqi.fi": "BENQI",
    "traderjoexyz.com": "Trader Joe",
    "pangolin.exchange": "Pangolin",
    "apeswap.finance": "ApeSwap",
    "biswap.org": "BiSwap",
    "woofi.com": "WOOFi",
    "vertexprotocol.com": "Vertex",
    "notional.finance": "Notional",
    "olympusdao.finance": "OlympusDAO",
    # CEXs
    "coinone.co.kr": "Coinone",
    "korbit.co.kr": "Korbit",
    "bitbank.cc": "bitbank",
    "bitso.com": "Bitso",
    "luno.com": "Luno",
    "zebpay.com": "ZebPay",
    "wazirx.com": "WazirX",
    "coindcx.com": "CoinDCX",
    "bitkub.com": "Bitkub",
    "indodax.com": "Indodax",
    # Infra / data
    "glassnode.com": "Glassnode",
    "cryptocompare.com": "CryptoCompare",
    "santiment.net": "Santiment",
    "intotheblock.com": "IntoTheBlock",
    "chainalysis.com": "Chainalysis",
    "elliptic.co": "Elliptic",
    "trmlabs.com": "TRM Labs",
    "goldsky.com": "Goldsky",
    "covalenthq.com": "Covalent",
    "ankr.com": "Ankr",
    # Bridges
    "relay.link": "Relay",
    "socket.tech": "Socket",
    "connext.network": "Connext",
    # NFT / social / gaming
    "looksrare.org": "LooksRare",
    "x2y2.io": "X2Y2",
    "layer3.xyz": "Layer3",
    "rabbithole.gg": "RabbitHole",
    "guild.xyz": "Guild",
    "axieinfinity.com": "Axie Infinity",
    # Stablecoins
    "usdd.io": "USDD",
    "angle.money": "Angle",
    "firstdigital.com": "First Digital",
    # Security
    "trailofbits.com": "Trail of Bits",
    "quantstamp.com": "Quantstamp",
    "hacken.io": "Hacken",
    "slowmist.io": "SlowMist",
    "peckshield.com": "PeckShield",
    "immunefi.com": "Immunefi",
    # Wallets
    "onekey.so": "OneKey",
    "safepal.com": "SafePal",
    "subwallet.app": "SubWallet",
    "talisman.xyz": "Talisman",
    "novawallet.io": "Nova Wallet",
    "token.im": "imToken",
    # Added 2026-12-08 (v1.0.7) — L1s/L2s, DeFi, wallets, CEXs,
    # infra/data and AI/decentralized compute. Every entry below is
    # the project's real official domain (verified from the project's
    # own site/docs); adding one also extends typo-squat and
    # brand-abuse coverage. Deliberately NOT added: io.net — its
    # domain label "io" is a TLD, so every .io domain's registrable
    # domain contains the "io" token and would false-positive as
    # io.net brand abuse (the same reason no other TLD-named label
    # is ever added as a brand).
    # L1s / L2s
    "bnbchain.org": "BNB Chain",
    "initia.xyz": "Initia",
    "somnia.network": "Somnia",
    "plume.org": "Plume",
    "inkonchain.com": "Ink",
    "unichain.org": "Unichain",
    "katana.network": "Katana",
    "tempo.xyz": "Tempo",
    "arc.network": "Arc",
    "risechain.com": "Rise Chain",
    "hemi.xyz": "Hemi",
    "nillion.com": "Nillion",
    "bob.build": "BOB",
    "lisk.com": "Lisk",
    "celo.org": "Celo",
    "mode.network": "Mode",
    "sophon.xyz": "Sophon",
    "xdc.network": "XDC",
    "kujira.network": "Kujira",
    "stargaze.zone": "Stargaze",
    "agoric.com": "Agoric",
    "penumbra.zone": "Penumbra",
    "evmos.org": "Evmos",
    "canto.io": "Canto",
    # DeFi
    "centrifuge.io": "Centrifuge",
    "goldfinch.finance": "Goldfinch",
    "truefi.io": "TrueFi",
    "clearpool.finance": "Clearpool",
    "lifinity.io": "Lifinity",
    "saros.finance": "Saros",
    "marginfi.com": "marginfi",
    "solend.fi": "Solend",
    "zeta.markets": "Zeta Markets",
    "flash.trade": "Flash Trade",
    "adrena.trade": "Adrena",
    "perpetual.finance": "Perpetual Protocol",
    "gains.trade": "Gains Network",
    "mux.network": "MUX Protocol",
    "lyra.finance": "Lyra",
    "dopex.io": "Dopex",
    # Wallets
    "electrum.org": "Electrum",
    "sparrowwallet.com": "Sparrow Wallet",
    "bluewallet.io": "BlueWallet",
    "wasabiwallet.io": "Wasabi Wallet",
    "mycelium.com": "Mycelium",
    "atomicwallet.io": "Atomic Wallet",
    "coinomi.com": "Coinomi",
    "guarda.com": "Guarda",
    "enjin.io": "Enjin",
    "coin98.com": "Coin98",
    "bitkeep.com": "Bitget Wallet",
    "senderwallet.io": "Sender Wallet",
    # CEXs
    "digifinex.com": "DigiFinex",
    "bitrue.com": "Bitrue",
    "ascendex.com": "AscendEX",
    "bitvavo.com": "Bitvavo",
    "cex.io": "CEX.IO",
    "paxful.com": "Paxful",
    "coinspot.com.au": "CoinSpot",
    "swyftx.com": "Swyftx",
    "coins.ph": "Coins.ph",
    "bit2me.com": "Bit2Me",
    # Infra / data
    "kaiko.com": "Kaiko",
    "amberdata.io": "Amberdata",
    "coinmetrics.io": "Coin Metrics",
    "moralis.io": "Moralis",
    "chainstack.com": "Chainstack",
    "lava.network": "Lava Network",
    "pokt.network": "Pocket Network",
    "subquery.network": "SubQuery",
    "dappradar.com": "DappRadar",
    "cryptorank.io": "CryptoRank",
    # AI / decentralized compute
    "bittensor.com": "Bittensor",
    "render.network": "Render",
    "akash.network": "Akash",
    "grass.io": "Grass",
    "availproject.org": "Avail",
    "gensyn.ai": "Gensyn",
    # Added 2026-12-09 (v1.0.8) — L1s/L2s, DeFi, CEXs, wallets,
    # infra/bridges/storage, NFT/social, security, stablecoins and
    # DAOs. Every entry below is the project's real official domain
    # (verified from the project's own site/docs); adding one also
    # extends typo-squat and brand-abuse coverage. Deliberately NOT
    # added: hey.xyz — the "hey" brand would false-positive on
    # hey.com, a real email service, the same way a bare common-word
    # brand would; the label is the brand, so a one-word common label
    # with a big unrelated namesake stays out.
    # L1s / L2s
    "story.foundation": "Story Protocol",
    "quai.network": "Quai Network",
    "aleo.org": "Aleo",
    "aztec.network": "Aztec",
    "minaprotocol.com": "Mina Protocol",
    "stacks.co": "Stacks",
    "nervos.org": "Nervos",
    "confluxnetwork.org": "Conflux",
    "kaia.io": "Kaia",
    "coredao.org": "Core DAO",
    "b3.fun": "B3",
    "zircuit.com": "Zircuit",
    # DeFi
    "fluid.io": "Fluid",
    "moonwell.fi": "Moonwell",
    "zerolend.xyz": "ZeroLend",
    "ionic.money": "Ionic",
    "kinetix.finance": "Kinetix",
    "saucerswap.finance": "SauceSwap",
    "helixapp.com": "Helix",
    "apex.exchange": "ApeX Protocol",
    "grvt.io": "GRVT",
    "paradex.trade": "Paradex",
    "extended.exchange": "Extended Exchange",
    "lighter.xyz": "Lighter",
    # CEXs
    "bitcoin.com": "Bitcoin.com",
    "bitopro.com": "BitoPro",
    "max-exchange.com": "MAX Exchange",
    "btse.com": "BTSE",
    "probit.com": "ProBit",
    "deepcoin.com": "Deepcoin",
    # Wallets
    "okto.tech": "Okto",
    "sequence.xyz": "Sequence Wallet",
    "privy.io": "Privy",
    "dynamic.xyz": "Dynamic",
    "magic.link": "Magic Link",
    "web3auth.io": "Web3Auth",
    # Infra / bridges / storage
    "supra.com": "Supra",
    "everclear.org": "Everclear",
    "hyperlane.xyz": "Hyperlane",
    "omni.network": "Omni Network",
    "union.build": "Union",
    "polymerlabs.org": "Polymer",
    "nosana.io": "Nosana",
    "fluence.network": "Fluence",
    "spheron.network": "Spheron",
    "storj.io": "Storj",
    "sia.tech": "Sia",
    # NFT / social / gaming
    "sound.xyz": "Sound",
    "audius.co": "Audius",
    "paragraph.xyz": "Paragraph",
    "orb.club": "Orb",
    "phaver.com": "Phaver",
    "decentraland.org": "Decentraland",
    # Security
    "sherlock.xyz": "Sherlock",
    "code4rena.com": "Code4rena",
    "cantina.xyz": "Cantina",
    "secure3.io": "Secure3",
    "verichains.io": "VeriChains",
    "chainsecurity.com": "ChainSecurity",
    "zellic.io": "Zellic",
    "spearbit.com": "Spearbit",
    # Stablecoins
    "reserve.org": "Reserve Protocol",
    "gyro.money": "Gyro",
    "agora.finance": "Agora",
    "mountainprotocol.com": "Mountain Protocol",
    "m0.org": "M0",
    # DAOs / governance
    "tally.xyz": "Tally",
    "boardroom.io": "Boardroom",
    "daodao.zone": "DAODAO",
    "aragon.org": "Aragon",
    "colony.io": "Colony",
    # Added 2026-12-09 (v1.0.9) — L1s/L2s, DeFi, infra/data, AI,
    # stablecoins, security, wallets, CEXs and NFT/gaming. Every entry
    # below is the project's real official domain (verified from the
    # project's own site/docs); adding one also extends typo-squat
    # and brand-abuse coverage. Names are the full project name, so
    # the brand is the full label/name — e.g. "Prisma Finance" (not
    # bare "Prisma") and "Keystone Wallet" (not bare "Keystone") —
    # because a bare common-word brand would false-positive on
    # unrelated companies (see BRAND_COLLISIONS below).
    # L1s / L2s
    "kaspa.org": "Kaspa",
    "xrpl.org": "XRPL",
    "ripple.com": "Ripple",
    "stellar.org": "Stellar",
    "internetcomputer.org": "Internet Computer",
    "ravencoin.org": "Ravencoin",
    "digibyte.org": "DigiByte",
    "bitcoincash.org": "Bitcoin Cash",
    "nimiq.com": "Nimiq",
    "oasys.games": "Oasys",
    "peaq.network": "peaq",
    "shardeum.org": "Shardeum",
    "manta.network": "Manta",
    "e.cash": "eCash",
    "golem.network": "Golem",
    # DeFi
    "superfluid.finance": "Superfluid",
    "sablier.com": "Sablier",
    "prismafinance.com": "Prisma Finance",
    "gravita.finance": "Gravita",
    "tokemak.xyz": "Tokemak",
    "redacted.finance": "Redacted",
    "defisaver.com": "DeFi Saver",
    "instadapp.io": "Instadapp",
    # Infra / data
    "snowtrace.io": "Snowtrace",
    "solana.fm": "Solana FM",
    "solanabeach.io": "Solana Beach",
    "celoscan.io": "CeloScan",
    "ftmscan.com": "FTMScan",
    "lineascan.build": "LineaScan",
    "blastscan.io": "BlastScan",
    "scrollscan.com": "ScrollScan",
    "berascan.com": "BeraScan",
    "sonicscan.org": "SonicScan",
    "helius.dev": "Helius",
    "syndica.io": "Syndica",
    "wormholescan.io": "WormholeScan",
    "growthepie.xyz": "growthepie",
    # AI / decentralized compute
    "primeintellect.ai": "Prime Intellect",
    "nousresearch.com": "Nous Research",
    "allora.network": "Allora",
    "humanityprotocol.com": "Humanity Protocol",
    # Stablecoins
    "levelusd.xyz": "Level USD",
    # Security
    "fuzzland.io": "Fuzzland",
    "osec.io": "OtterSec",
    "codehawks.com": "CodeHawks",
    "cyfrin.io": "Cyfrin",
    "runtimeverification.com": "Runtime Verification",
    "hexens.io": "Hexens",
    "mixbytes.io": "MixBytes",
    "abdk.consulting": "ABDK",
    "dedaub.com": "Dedaub",
    "blocksec.com": "BlockSec",
    "gopluslabs.io": "GoPlus Security",
    "scamsniffer.io": "Scam Sniffer",
    "revoke.cash": "Revoke.cash",
    "forta.org": "Forta",
    # Wallets
    "ambire.com": "Ambire",
    "blocto.app": "Blocto",
    "mathwallet.org": "MathWallet",
    "tokenpocket.pro": "TokenPocket",
    "gridplus.io": "GridPlus",
    "keystonewallet.com": "Keystone Wallet",
    "dcentwallet.com": "D'CENT",
    # CEXs
    "hitbtc.com": "HitBTC",
    "exmo.com": "EXMO",
    "latoken.com": "LATOKEN",
    "zb.com": "ZB",
    "coinmetro.com": "CoinMetro",
    "btcc.com": "BTCC",
    # NFT / gaming
    "godsunchained.com": "Gods Unchained",
    "splinterlands.com": "Splinterlands",
    "illuvium.io": "Illuvium",
    "treasure.lol": "Treasure",
    "sudoswap.xyz": "SudoSwap",
    "nftx.io": "NFTX",
    "simplehash.com": "SimpleHash",
    "poap.xyz": "POAP",
    "nouns.wtf": "Nouns",
    "nouns.com": "Nouns",
    # Added 2026-12-10 (v1.1.0) — L1s/L2s, DeFi, DEX/aggregators,
    # infra/data, bridges, wallets, CEXs, NFT/gaming, security. Every
    # entry below is the project's real official domain (verified from
    # the project's own site/docs); adding one also extends typo-squat
    # and brand-abuse coverage. Collision checks done the same day:
    # the .com twin of several of these is a different, established
    # company (sonic.com = Sonic ISP, zapper.com = Zapper payments,
    # aptos.com = Aptos POS, backpack.com = BackPack travel,
    # fetch.com = Fetch Rewards,
    # dia.com = Dia & Co, tac.com = Schneider TAC, tron.com = TRON
    # Secure Email, juno.com = Juno ISP, cash.com = Cash loans,
    # cashapp.com = Cash App's alternate domain, quicksilver.com =
    # Quicksilver Software, enso.com = Stora Enso, gravity.com =
    # Gravity) — all verified live 2026-12-10 and added to
    # BRAND_COLLISIONS below, so the real site is not flagged. Two
    # .com twins turned out to be the project itself (avalanche.com
    # = Ava Labs, badger.com = BadgerDAO, superstate.com =
    # Superstate) and are listed as official too. One more
    # correction the same day: polkadot.com was listed as official
    # since v1.0.5, but it is a messaging app, not the Polkadot
    # network — it is removed from the official list and moved to
    # BRAND_COLLISIONS (see the note at its old entry). Skipped on
    # purpose: saga.xyz / usual.money / arcus.xyz / rhino.fi /
    # plasma.to / meson.fi / babylonchain.io / mellow.finance /
    # stride.zone / persistence.one — each one's .com twin is a
    # real or unverifiable site sharing the brand word, and io.net
    # / de.fi — their first label ("io"/"de") is a TLD token, so
    # adding them would flag every .io / .de domain as brand abuse.
    # L1s / L2s
    "sonic.xyz": "Sonic",
    "mantrachain.io": "MANTRA",
    "xdc.org": "XDC Network",
    "merlinchain.io": "Merlin Chain",
    "bouncebit.io": "BounceBit",
    "nibiru.fi": "Nibiru",
    "neutron.org": "Neutron",
    "juno.network": "Juno",
    "astroport.fi": "Astroport",
    "gravity.xyz": "Gravity",
    "avalanche.network": "Avalanche",
    "avalanche.com": "Avalanche",
    "tron.network": "TRON",
    "polkadot.network": "Polkadot",
    "aptos.dev": "Aptos",
    # DeFi
    "stakedao.org": "Stake DAO",
    "badger.finance": "Badger",
    "badger.com": "Badger",
    "ajna.finance": "Ajna",
    "superstate.co": "Superstate",
    "superstate.com": "Superstate",
    "resolv.xyz": "Resolv",
    "sperax.io": "Sperax",
    "yala.xyz": "Yala",
    "tac.build": "TAC",
    "openocean.finance": "OpenOcean",
    "cash.app": "Cash App",
    # DEX / aggregators
    "bebop.xyz": "Bebop",
    "enso.finance": "Enso",
    "thena.fi": "THENA",
    "ramses.exchange": "Ramses",
    "vooi.io": "Vooi",
    "symm.io": "Symmio",
    "sushi.com": "Sushi",
    "dodoex.io": "DODO",
    "variational.io": "Variational",
    # Infra / data
    "livepeer.org": "Livepeer",
    "oceanprotocol.com": "Ocean Protocol",
    "fetch.ai": "Fetch.ai",
    "helium.com": "Helium",
    "bandprotocol.com": "Band Protocol",
    "dia.org": "DIA",
    "chroniclelabs.org": "Chronicle",
    "singularitynet.io": "SingularityNET",
    "hivemapper.com": "Hivemapper",
    "omniflix.network": "OmniFlix",
    "cudos.org": "Cudos",
    "desmos.network": "Desmos",
    "zapper.xyz": "Zapper",
    # Bridges
    "routerprotocol.com": "Router Protocol",
    "magpiexyz.io": "Magpie",
    "symbiosis.finance": "Symbiosis",
    "quicksilver.zone": "Quicksilver",
    # Wallets
    "coolwallet.io": "CoolWallet",
    "secuxtech.com": "SecuX",
    "ellipal.com": "ELLIPAL",
    "bitbox.swiss": "BitBox",
    "blockstream.com": "Blockstream",
    "keepkey.com": "KeepKey",
    "muun.com": "Muun",
    "phoenix.acinq.co": "Phoenix Wallet",
    # NOTE: a 3-label entry can never match the trusted check — the
    # registrable domain of phoenix.acinq.co is acinq.co — so acinq.co
    # is listed as official too ("ACINQ") and phoenix.acinq.co is
    # trusted as its subdomain. The phoenix.acinq.co entry itself only
    # contributes the "phoenix" brand, so phoenix-claim.com is still
    # flagged.
    "acinq.co": "ACINQ",
    "breez.technology": "Breez",
    "zeusln.com": "Zeus",
    "alby.co": "Alby",
    "phantom.com": "Phantom",
    # CEXs
    "etoro.com": "eToro",
    "robinhood.com": "Robinhood",
    "webull.com": "Webull",
    "woox.io": "WOO X",
    "backpack.exchange": "Backpack Exchange",
    # NFT / gaming
    "sandbox.game": "The Sandbox",
    "apecoin.com": "ApeCoin",
    "yuga.com": "Yuga Labs",
    # Security
    "slowmist.com": "SlowMist",
    "blockaid.io": "Blockaid",
    # Added 2026-12-11 (v1.1.1) — L1s/L2s, DeFi, DEX/aggregators,
    # infra/data, wallets, CEXs, NFT/gaming, security, media,
    # payments. Every entry below is the project's real official
    # domain (verified live the same day, HTTP 200 with real
    # content); adding one also extends typo-squat and brand-abuse
    # coverage. Collision checks done the same day: the .com twin
    # of several of these is a different, established company
    # (noble.com = Noble Supply, skip.com = Skip, perennial.com =
    # Perennial wealth management, huma.com = Huma, premia.com =
    # Banco Popular PREMIA, bancor.com = Bancor accounting,
    # equilibria.com = Equilibria personality, leather.com =
    # San Diego Leather Jacket Factory, frontier.com = Frontier
    # Communications, ctrl.com = CTRL ERP, cosmostation.com =
    # Cosmostation cosmetics, hey.com = Basecamp Hey,
    # pixels.com = Pixels art marketplace, salusec.com =
    # Salusec BV, juicebox.com = Juicebox AI recruiting,
    # sourcify.com = Sourcify manufacturing, frame.com = FRAME
    # dev-tools) — all verified live 2026-12-11 and added to
    # BRAND_COLLISIONS below, so the real site is not flagged.
    # The .com twin of several others is the project itself
    # (enkrypt.com = Enkrypt, ethplorer.com redirects to
    # ethplorer.io, mintscan.com = Mintscan, changenow.com =
    # ChangeNOW, blockworks.com = Blockworks, pashov.com =
    # Pashov Audit Group, webacy.com = Webacy, ostium.com =
    # Ostium) — no collision needed. Dropped after live checks:
    # movementlabs.xyz / penpie.xyz / nearblocks.io / aptoscan.com
    # / l2scan.co / blowfish.xyz (connection fails from here),
    # elixir.xyz (404 GitHub Pages "Site not found" — the project
    # moved), blockchair.com (401, no content), harpie.io (now
    # serves an unrelated gambling page, not Harpie), entangle.fi
    # / zengo.com / tokensniffer.com / thedefiant.io /
    # coingate.com / beincrypto.com / koinly.io / cointracker.io /
    # bluefin.com / succinct.com / hypernative.com (Cloudflare
    # challenge, content unverified), coindesk.com (429 Vercel
    # checkpoint), theblock.co / cryptoslate.com (Cloudflare /
    # Vercel checkpoint), rugdoc.io (520). Skipped on purpose:
    # taho.com / abracadabra.com / layerswap.com (for-sale or
    # acquisition-inquiry pages — flagging them is correct, not a
    # false positive, per the golem.com / treasure.com rule);
    # orderly.com / bigtime.com (placeholder pages); backed.com /
    # suiscan.com / xaman.com / parallel.com / getfoundry.com /
    # altlayer.com (empty or single-word pages, unverifiable);
    # uma.com / kwenta.com / harvest.com / vest.com / mempool.com /
    # simpleswap.com / mercuryo.com / foundation.com / decrypt.com /
    # walletguard.com / starkscan.com (unreachable from here,
    # unverified) — their brands were still added from the
    # verified primary domain; the twins stay flaggable until
    # verified live.
    # L1s / L2s
    "orderly.network": "Orderly",
    "uma.xyz": "UMA",
    "altlayer.io": "AltLayer",
    "noble.xyz": "Noble",
    "layerswap.io": "Layerswap",
    "skip.money": "Skip",
    # DeFi
    "kwenta.io": "Kwenta",
    "perennial.finance": "Perennial",
    "huma.finance": "Huma Finance",
    "harvest.finance": "Harvest",
    "premia.finance": "Premia",
    "seamlessprotocol.com": "Seamless Protocol",
    "bancor.network": "Bancor",
    "abracadabra.money": "Abracadabra",
    "equilibria.fi": "Equilibria",
    "backed.fi": "Backed",
    "originprotocol.com": "Origin Protocol",
    # DEX / aggregators
    "ostium.app": "Ostium",
    "vest.exchange": "Vest",
    "bluefin.io": "Bluefin",
    "synfutures.com": "SynFutures",
    # Infra / data
    "succinct.xyz": "Succinct",
    "risczero.com": "RISC Zero",
    "sourcify.dev": "Sourcify",
    "getfoundry.sh": "Foundry",
    "mempool.space": "mempool.space",
    "mintscan.io": "Mintscan",
    "ethplorer.io": "Ethplorer",
    "suiscan.xyz": "SuiScan",
    "starkscan.co": "Starkscan",
    # Wallets
    "leather.io": "Leather",
    "frontier.xyz": "Frontier",
    "ctrl.xyz": "Ctrl",
    "enkrypt.io": "Enkrypt",
    "frame.sh": "Frame",
    "taho.xyz": "Taho",
    "gemwallet.com": "Gem Wallet",
    "xaman.app": "Xaman",
    "cosmostation.io": "Cosmostation",
    # CEXs / custody / on-ramps
    "uphold.com": "Uphold",
    "bitgo.com": "BitGo",
    "fireblocks.com": "Fireblocks",
    "anchorage.com": "Anchorage Digital",
    "changelly.com": "Changelly",
    "simpleswap.io": "SimpleSwap",
    "changenow.io": "ChangeNOW",
    "moonpay.com": "MoonPay",
    "transak.com": "Transak",
    "mercuryo.io": "Mercuryo",
    # NFT / gaming
    "foundation.app": "Foundation",
    "niftygateway.com": "Nifty Gateway",
    "hey.xyz": "Hey",
    "bigtime.gg": "Big Time",
    "mythicalgames.com": "Mythical Games",
    "pixels.xyz": "Pixels",
    "parallel.life": "Parallel",
    "staratlas.com": "Star Atlas",
    # Security
    "salusec.io": "Salus",
    "beosin.com": "Beosin",
    "certora.com": "Certora",
    "hypernative.io": "Hypernative",
    "solidityscan.com": "SolidityScan",
    "walletguard.app": "WalletGuard",
    "webacy.com": "Webacy",
    "pashov.net": "Pashov",
    # Media / DAOs / payments
    "bankless.com": "Bankless",
    "decrypt.co": "Decrypt",
    "blockworks.co": "Blockworks",
    "shapeshift.com": "ShapeShift",
    "juicebox.money": "Juicebox",
    "cointelegraph.com": "Cointelegraph",
    "bitpay.com": "BitPay",
    "opennode.com": "OpenNode",
    "banxa.com": "Banxa",
    "rotki.com": "Rotki",
    # Added 2026-12-12 (v1.1.2) — chains/gaming, DeFi, infra/data,
    # CEXs/payments/TradFi issuers, funds/market makers, wallets,
    # security/oracles/AI. Every entry below is the project's real
    # official domain (verified live the same day: DNS resolves and
    # HTTPS answers 200 with the project's own title/content);
    # adding one also extends typo-squat and brand-abuse coverage.
    # Collision checks done the same day: the .com twin of several
    # of these is a different, established company (boba.com = Boba
    # baby carriers, rootstock.com = Rootstock Software ERP,
    # telos.com = Telos identity solutions, lista.com = LISTA
    # industrial equipment, lombard.com = Lombard Asset Finance,
    # stader.com = StaderArt blog, echelon.com = EnOcean,
    # amnis.com = Cytek Biosciences, turbos.com = OEM turbos,
    # aftermath.com = Aftermath cleanup services, chorus.com =
    # Chorus AI employees, wagmi.com = Wagmi DEX, particle.com =
    # Beckman Coulter, ponder.com = Ponder sports flooring,
    # strike.com = STRIKE lifestyle brand, blink.com = Amazon
    # Blink, fold.com = Amicus Therapeutics) — all verified live
    # 2026-12-12 and added to BRAND_COLLISIONS below, so the real
    # site is not flagged. The .com twin of several others is the
    # project itself or a redirect to it (coinswitch.com ->
    # coinswitch.co, fedimint.com -> fedimint.org) — no collision
    # needed. Parked/for-sale/coming-soon twins (stakewise.com,
    # zerodev.com, nunchuk.com, solidity.com, joule.com,
    # polychain.com) and empty placeholder twins (naviprotocol.com,
    # thala.com, viem.com, pimlico.com, zaif.com, relai.com,
    # cashu.com, railgun.com, witnet.com, virtuals.com) are
    # deliberately NOT exempted — flagging a parked page that
    # borrows a project brand is correct, not a false positive.
    # Dropped after live checks: morph.network / goat.network /
    # waxp.io / archway.io / polynomial.fi / ipor.io /
    # contango.xyz / dolomite.io / wildcat.finance / hibachi.xyz /
    # cetus.zone / scallop.io / haedal.xyz / biconomy.io /
    # paradigm.xyz / multicoin.capital / tellor.io / elfi.xyz /
    # panora.exchange / drpc.org (the project site is live, but
    # its .com brand twin is unreachable or bot-challenged from
    # here, so it cannot be verified as a real company, a parked
    # page, or the project itself — skipped rather than risk
    # false-positiving a real site), persistence.one / saga.xyz /
    # usecorn.com (domain repurposed: now an AI-employees
    # business / character-AI app / members' card club, not the
    # crypto project), penpie.xyz (for sale), elixir.xyz (404
    # GitHub Pages), mintify.xyz (530 origin DNS error),
    # kroma.network (coming-soon placeholder), harpie.io (still
    # an unrelated gambling page), artemis.xyz (redirects to an
    # investing app, not the crypto analytics site), dawninternet
    # .com (redirects to an unrelated RWA protocol),
    # avantisfi.com (redirects to veranta.xyz — rebranded, twin
    # unverified), a16zcrypto.com (redirects to a16zfrontier.com).
    # Chains / gaming
    "apechain.com": "ApeChain",
    "stepn.com": "STEPN",
    "gunzilla.com": "Gunzilla",
    "boba.network": "Boba Network",
    "rootstock.io": "Rootstock",
    "socios.com": "Socios",
    "telos.net": "Telos",
    "vaulta.com": "Vaulta",
    "aurory.io": "Aurory",
    "wemix.com": "WEMIX",
    "zentry.com": "Zentry",
    "sorare.com": "Sorare",
    # DeFi / staking / trading
    "lista.org": "Lista DAO",
    "chainbase.com": "Chainbase",
    "lombard.finance": "Lombard",
    "staderlabs.com": "Stader",
    "echelon.market": "Echelon",
    "joule.finance": "Joule",
    "amnis.finance": "Amnis",
    "envio.dev": "Envio",
    "everstake.com": "Everstake",
    "geckoterminal.com": "GeckoTerminal",
    "turbos.finance": "Turbos",
    "aftermath.finance": "Aftermath",
    "naviprotocol.io": "NAVI Protocol",
    "moonshot.com": "Moonshot",
    "bonkbot.io": "BonkBot",
    "thala.fi": "Thala",
    "stakewise.io": "StakeWise",
    "chorus.one": "Chorus One",
    # Infra / data / dev tools
    "oklink.com": "OKLink",
    "soliditylang.org": "Solidity",
    "wagmi.sh": "wagmi",
    "viem.sh": "viem",
    "rainbowkit.com": "RainbowKit",
    "litprotocol.com": "Lit Protocol",
    "particle.network": "Particle",
    "ponder.sh": "Ponder",
    "pimlico.io": "Pimlico",
    "zerodev.app": "ZeroDev",
    "publicnode.com": "PublicNode",
    "coinglass.com": "CoinGlass",
    # CEXs / payments / TradFi issuers
    "weex.com": "WEEX",
    "pintu.co.id": "Pintu",
    "mudrex.com": "Mudrex",
    "coinswitch.co": "CoinSwitch",
    "zaif.jp": "Zaif",
    "paymium.com": "Paymium",
    "relai.app": "Relai",
    "strike.me": "Strike",
    "venmo.com": "Venmo",
    "stripe.com": "Stripe",
    "blackrock.com": "BlackRock",
    "fidelity.com": "Fidelity",
    # Funds / market makers
    "electriccapital.com": "Electric Capital",
    "polychain.capital": "Polychain",
    "dragonfly.com": "Dragonfly",
    "wintermute.com": "Wintermute",
    "keyrock.com": "Keyrock",
    "jumpcrypto.com": "Jump Crypto",
    # Wallets / Bitcoin
    "reown.com": "Reown",
    "walletofsatoshi.com": "Wallet of Satoshi",
    "blink.sv": "Blink",
    "nunchuk.io": "Nunchuk",
    "foldapp.com": "Fold",
    "coldcard.com": "COLDCARD",
    "cashu.space": "Cashu",
    "fedimint.org": "Fedimint",
    # Security / oracles / AI
    "halborn.com": "Halborn",
    "cyberscope.io": "Cyberscope",
    "nexusmutual.io": "Nexus Mutual",
    "railgun.org": "RAILGUN",
    "witnet.io": "Witnet",
    "virtuals.io": "Virtuals Protocol",
    "aethir.com": "Aethir",
    # Added 2026-12-13 (v1.1.3) — L1s/L2s/DePIN/AI, DeFi/stablecoins,
    # CEXs, TradFi issuers/mining, wallets/security/infra/data,
    # NFT/gaming, payments. Every entry below is the project's real
    # official domain (verified live the same day: HTTPS 200 after
    # at most 5 redirects, final host on the same registrable
    # domain, page title/content naming the project, not parked /
    # for-sale / repurposed); adding one also extends typo-squat
    # and brand-abuse coverage. Three .com twins redirect to the
    # project itself and are listed as official too (brale.com,
    # foxbit.com -> foxbit.com.br, cryptoslam.com ->
    # cryptoslam.io), so the redirecting twin is trusted instead
    # of flagged for its own brand. Collision checks done the
    # same day: the .com twin of several of these is a different,
    # established company (dimo.com = DIMO Corp aircraft parts,
    # ritual.com = Ritual vitamins, stakestone.com = Stake Stone
    # marble, spectra.com = Spectra server maintenance,
    # kodiak.com = Kodiak Sciences, canaan.com = Canaan Partners,
    # luxor.com redirects to MGM's Luxor hotel, dfns.com = DFNS
    # shoe care, radix.com = Radix multifamily software,
    # bitwise.com = Bitwise Solutions, offthegrid.com = Off the
    # Grid food trucks, galaxydigital.com = Galaxy Digital
    # volunteer software) — all verified live 2026-12-13 and
    # added to BRAND_COLLISIONS below. Parked/for-sale/empty
    # twins (citrea.com, bitlayer.com, spiko.com, ekubo.com,
    # term.com, babylonlabs.com, acala.com, alephium.com,
    # olas.com, pell.com, satlayer.com, ariesmarkets.com,
    # infrared.com, mevblocker.com, nodereal.com) are
    # deliberately NOT exempted. A few distinctive coined-name
    # twins do not answer HTTPS from here at all (kadena.com,
    # vara.com, fragmetric.com, mercadobitcoin.com, ndax.com,
    # triv.com, sigmaprime.com, ethstaker.com, basepaint.com,
    # flexa.com, espressosystems.com) — the coined label is not
    # a common word an unrelated established company would share,
    # so the project is listed and the silent twin stays
    # flaggable. Dropped after live checks: canton.network /
    # glow.app / gauntlet.xyz / rated.network / request.network
    # / stork.network / ultrasound.money / xy.finance /
    # shadow.so / velo.xyz (common-word brand whose .com twin is
    # unreachable, bot-challenged or a placeholder from here, so
    # it cannot be verified — skipped rather than risk
    # false-positiving a real site), nostra.finance (protocol
    # paused), blastapi.io (service-deprecation notice),
    # tokenunlocks.com (for sale), unlonely.app (repurposed to
    # an online-casino page), moonbirds.com (rebranded, no
    # Moonbirds content), bitfarms.com / buenbit.com (redirect
    # to a different company, Keel / Nexo), astria.org (404),
    # shib.io (530), xai.games / kaito.ai / coinw.com /
    # pudgypenguins.com / larvalabs.com / beaconcha.in /
    # solv.finance (403 bot challenge), mor.org / kalshi.com /
    # grayscale.com / doodles.app (429 checkpoint),
    # tokocrypto.com (451), jediswap.xyz / ratex.io /
    # edennetwork.io / blocknative.com / rabbitx.io /
    # anzen.finance / rupiahtoken.com (unreachable),
    # gaianet.ai / elizaos.ai (200 with an empty body, project
    # unverified), margex.com (200 but no project name in the
    # served content).
    # L1s / L2s / DePIN / AI
    "kadena.io": "Kadena",
    "radixdlt.com": "Radix",
    "acala.network": "Acala",
    "alephium.org": "Alephium",
    "citrea.xyz": "Citrea",
    "babylonlabs.io": "Babylon",
    "dimo.org": "DIMO",
    "geodnet.com": "GEODNET",
    "weatherxm.com": "WeatherXM",
    "ritual.net": "Ritual",
    "espressosys.com": "Espresso Systems",
    "vara.network": "Vara",
    "bitlayer.org": "Bitlayer",
    # DeFi / stablecoins
    "term.finance": "Term Finance",
    "openeden.com": "OpenEden",
    "spiko.io": "Spiko",
    "kerneldao.com": "KernelDAO",
    "pell.network": "Pell",
    "fragmetric.xyz": "Fragmetric",
    "ekubo.org": "Ekubo",
    "ariesmarkets.xyz": "Aries Markets",
    "globaldollar.com": "Global Dollar",
    "brale.xyz": "Brale",
    "brale.com": "Brale",
    "stakestone.io": "StakeStone",
    "satlayer.xyz": "SatLayer",
    "spectra.finance": "Spectra",
    "kodiak.finance": "Kodiak",
    # CEXs
    "xt.com": "XT.COM",
    "paribu.com": "Paribu",
    "mercadobitcoin.com.br": "Mercado Bitcoin",
    "foxbit.com.br": "Foxbit",
    "foxbit.com": "Foxbit",
    "swissborg.com": "SwissBorg",
    "ndax.io": "NDAX",
    "bullbitcoin.com": "Bull Bitcoin",
    "independentreserve.com": "Independent Reserve",
    "primexbt.com": "PrimeXBT",
    "btcturk.com": "BtcTurk",
    "triv.co.id": "Triv",
    # TradFi issuers / mining
    "galaxy.com": "Galaxy Digital",
    "bitwiseinvestments.com": "Bitwise",
    "21shares.com": "21Shares",
    "hashdex.com": "Hashdex",
    "hut8.com": "Hut 8",
    "f2pool.com": "F2Pool",
    "antpool.com": "Antpool",
    "braiins.com": "Braiins",
    "bitmain.com": "Bitmain",
    "canaan.io": "Canaan",
    "luxor.tech": "Luxor",
    # Wallets / security / infra / data
    "dfns.co": "DFNS",
    "fordefi.com": "Fordefi",
    "turnkey.com": "Turnkey",
    "safeheron.com": "Safeheron",
    "sigmaprime.io": "Sigma Prime",
    "coinspect.com": "Coinspect",
    "hackenproof.com": "HackenProof",
    "kerberus.com": "Kerberus",
    "bloxroute.com": "bloXroute",
    "mevblocker.io": "MEV Blocker",
    "cryptoslam.io": "CryptoSlam",
    "cryptoslam.com": "CryptoSlam",
    "nodereal.io": "NodeReal",
    "ethstaker.org": "EthStaker",
    "chainpatrol.com": "ChainPatrol",
    # NFT / gaming
    "azuki.com": "Azuki",
    "coolcats.com": "Cool Cats",
    "veefriends.com": "VeeFriends",
    "gameoffthegrid.com": "Off The Grid",
    "thetanarena.com": "Thetan Arena",
    "basepaint.xyz": "BasePaint",
    # Payments
    "wise.com": "Wise",
    "rampnetwork.com": "Ramp Network",
    "flexa.co": "Flexa",
    # Added 2026-12-14 (v1.1.4) — chains/ZK/AI/DePIN, DeFi/RWA,
    # custody/trading/infra/explorers, gaming/NFT/social/Bitcoin,
    # TradFi/fund/media/security. Every entry below is the
    # project's real official domain (verified live the same day:
    # HTTPS 200 after at most 5 redirects, page title/content
    # naming the project, not parked / for-sale / repurposed);
    # adding one also extends typo-squat and brand-abuse
    # coverage. Six .com twins redirect to the project itself
    # (or are its final host) and are listed as official too
    # (phala.com, anoma.com -> anoma.net, saharaai.com,
    # xmtp.com -> xmtp.org, gala.com, crystalintelligence.com),
    # so the redirecting twin is trusted instead of flagged for
    # its own brand. Collision checks done the same day: the
    # .com twin of several of these is a different, established
    # company (bifrost.com = cloud gaming, equilibrium.com =
    # enterprise AI content, composable.com = composable
    # commerce, heima.com = appliance parts, dash.com redirects
    # to P&G's Dash detergent, grin.com = GRIN self-publishing,
    # nexus.com = Amphenol NEXUS, sentient.com = Sentient Jet,
    # streamr.com = serverless video, credix.com = Credix
    # cards, edgex.com = asset tracking, falcon.com = agent
    # platform, avant.com = Avant loans, taurus.com = Taurus
    # Software, cryptopunks.com = CryptoPunks fan site,
    # framework.com = Framework/FRED language, notabene.com =
    # Nota Bene) — all verified live 2026-12-14 and added to
    # BRAND_COLLISIONS below. Parked/for-sale/empty/placeholder
    # twins (darwinia.com default WordPress blog, levana.com,
    # shadeprotocol.com, suilend.com for sale, infrared.com,
    # carbondefi.com, mindnetwork.com parked, firo.com for
    # sale, axiom.com for acquisition, 0g.com, stable.com,
    # beam.com under construction, bisq.com, nownodes.com,
    # subscan.com) are deliberately NOT exempted. A few
    # distinctive coined-name twins do not answer HTTPS from
    # here at all (brevis.com, herodotus.com, saharalabs.com,
    # openledger.com, bucketprotocol.com, typus.com, flowx.com,
    # layerbank.com, securitize.com, cumberland.com,
    # ambergroup.com, getblock.com, gnosisscan.com, damus.com)
    # — the coined label is not a common word an unrelated
    # established company would share, so the project is listed
    # and the silent twin stays flaggable. Dropped after live
    # checks: crust.network / zeitgeist.pm / ambient.finance /
    # provenance.io / status.im / push.org / primal.net /
    # casa.io / fantasy.top / bsky.app / joinmastodon.org /
    # stably.io / sns.id (common-word brand whose .com twin is
    # unreachable, bot-challenged or an unreadable JS shell
    # from here, so it cannot be verified — skipped rather
    # than risk false-positiving a real site), shiden.network
    # (for sale), picasso.network / essential.builders
    # (repurposed to slot/togel gambling pages), kite.ai
    # (a different AI-marketer company, not the Kite chain),
    # d3.inc (redirects to an agentic-traffic page, no naming
    # content), hiddenroad.com / ciphermining.com /
    # bigdipper.live / waku.org (redirect to a different or
    # rebranded company), trufflesuite.com (archive subdomain,
    # deprecated), joinmarket.org (200 with an empty body),
    # kilt.io / recall.network (404), figure.com /
    # straitsx.com / lagrange.dev / figment.io / tronscan.org /
    # routescan.io / hodlhodl.com / unchained.com /
    # wisdomtree.com / sygna.io / cookie.fun / paypal.com /
    # pirate.black (403 bot challenge), dialect.to (503),
    # tokenview.io (security-verification captcha page),
    # interlay.io / hydradx.io / basilisk.cloud /
    # mangata.finance / ajuna.network / marsprotocol.io /
    # whitewhale.money / kriya.finance / cellana.finance /
    # thruster.finance / pac.finance / orbitprotocol.io /
    # clipper.exchange / loopring.io / cap.money /
    # infinifi.xyz / polymesh.network / copper.co /
    # falconx.io / b2c2.com / gsr.io / dwf-labs.com /
    # bullish.com / blockdaemon.com / kiln.fi / p2p.org /
    # hashquark.io / suivision.xyz / moonscan.io /
    # polkascan.io / voyager.online / revolut.com / n26.com /
    # mara.com / terawulf.com / coresci.com / bitdeer.com /
    # argoblockchain.com / dmgblockchain.com / vaneck.com /
    # franklintempleton.com / placeholder.vc /
    # merklescience.com / romenetwork.io / openbook.dex /
    # mango.markets / echo-protocol.xyz / metaco.com
    # (unreachable on two attempts).
    # Chains / ZK / AI / DePIN
    "bifrost.io": "Bifrost",
    "phala.network": "Phala",
    "phala.com": "Phala",
    "darwinia.network": "Darwinia",
    "equilibrium.io": "Equilibrium",
    "composable.finance": "Composable",
    "heima.network": "Heima",
    "dash.org": "Dash",
    "decred.org": "Decred",
    "horizen.io": "Horizen",
    "firo.org": "Firo",
    "grin.mw": "Grin",
    "brevis.network": "Brevis",
    "nexus.xyz": "Nexus",
    "axiom.xyz": "Axiom",
    "herodotus.dev": "Herodotus",
    "anoma.net": "Anoma",
    "anoma.com": "Anoma",
    "0g.ai": "0G",
    "saharalabs.ai": "Sahara AI",
    "saharaai.com": "Sahara AI",
    "sentient.xyz": "Sentient",
    "mindnetwork.xyz": "Mind Network",
    "openledger.xyz": "OpenLedger",
    "stable.xyz": "Stable",
    "beam.mw": "Beam",
    "streamr.network": "Streamr",
    "xmtp.org": "XMTP",
    "xmtp.com": "XMTP",
    # DeFi / RWA
    "levana.finance": "Levana",
    "shadeprotocol.io": "Shade Protocol",
    "erisprotocol.com": "Eris Protocol",
    "suilend.fi": "Suilend",
    "bucketprotocol.io": "Bucket Protocol",
    "typus.finance": "Typus",
    "flowx.finance": "FlowX",
    "liquidswap.com": "Liquidswap",
    "beraborrow.com": "Beraborrow",
    "infrared.finance": "Infrared",
    "layerbank.finance": "LayerBank",
    "credix.finance": "Credix",
    "edgex.exchange": "edgeX",
    "falcon.finance": "Falcon Finance",
    "avantprotocol.com": "Avant",
    "securitize.io": "Securitize",
    "tokeny.com": "Tokeny",
    "carbondefi.xyz": "Carbon DeFi",
    # Custody / trading / infra / explorers
    "taurushq.com": "Taurus",
    "cumberland.io": "Cumberland",
    "ambergroup.io": "Amber Group",
    "edxmarkets.com": "EDX Markets",
    "archax.com": "Archax",
    "lmax.com": "LMAX",
    "luganodes.com": "Luganodes",
    "rockx.com": "RockX",
    "getblock.io": "GetBlock",
    "nownodes.io": "NOWnodes",
    "subscan.io": "Subscan",
    "gnosisscan.io": "Gnosisscan",
    # Gaming / NFT / social / Bitcoin
    "gala.games": "Gala Games",
    "gala.com": "Gala Games",
    "wilderworld.com": "Wilder World",
    "cryptopunks.app": "CryptoPunks",
    "myria.com": "Myria",
    "damus.io": "Damus",
    "bisq.network": "Bisq",
    "peachbitcoin.com": "Peach Bitcoin",
    # TradFi / fund / media / security
    "cleanspark.com": "CleanSpark",
    "coinshares.com": "CoinShares",
    "panteracapital.com": "Pantera Capital",
    "framework.ventures": "Framework Ventures",
    "bitcoinmagazine.com": "Bitcoin Magazine",
    "crystalblockchain.com": "Crystal Intelligence",
    "crystalintelligence.com": "Crystal Intelligence",
    "notabene.id": "Notabene",
    # Added 2026-12-15 (v1.1.5) — chains/Bitcoin/social,
    # DeFi/DEX/perps, wallets/hardware, explorers/infra,
    # media/security. Every entry below is the project's real
    # official domain (verified live the same day: HTTPS 200
    # after at most 5 redirects, page title/content naming the
    # project, not parked / for-sale / repurposed); adding one
    # also extends typo-squat and brand-abuse coverage. Seven
    # redirect twins are listed as official too (worldcoin.com
    # and worldcoin.org both land on world.org, deso.org lands
    # on deso.com, logx.trade lands on logx.network,
    # tonkeeper.com lands on keeperwallet.com, fleek.xyz lands
    # on fleek.sh, squads.so lands on squads.xyz, taostats.com
    # lands on taostats.io), so the redirecting twin is trusted
    # instead of flagged for its own brand. Collision checks
    # done the same day: the .com twin of several of these is a
    # different, established company (exponent.com = Exponent
    # engineering consulting, hive.com = Hive project
    # management, nad.com = NAD supplement news, pontem.com =
    # Pontem Software, rekt.com = Rekt energy drink, triton.com
    # = Triton, woo.com redirects to WooCommerce, liquid.com =
    # Liquid (Quoine), paladin.com redirects to Arkema,
    # zeus.com redirects to Ivanti, squads.com = Squads) — all
    # verified live 2026-12-15 and added to BRAND_COLLISIONS
    # below. Parked/placeholder/for-sale twins (fluxbeam.com,
    # meson.com, nightly.com, derive.com, d8x.com for sale,
    # vyper.com for sale) are deliberately NOT exempted. A few
    # distinctive coined-name twins do not answer HTTPS from
    # here at all (asigna.com, azuro.com, bullx.com, cetus.com,
    # chainflip.com, coinsult.com, klever.com, owlto.com,
    # panora.com, piperx.com, paladinsec.com, tonscan.com,
    # tronlink.com, shyft.com, solblaze.com, swapkit.com,
    # fleek.com, pumpbtc.com, goosefx.com) — the coined label
    # is not a common word an unrelated established company
    # would share, so the project is listed and the silent twin
    # stays flaggable. Dropped after live checks: stabble.org
    # (repurposed to a crypto-casino ranking page),
    # friend.tech (redirects to a BaseScan address page),
    # suiet.app (sunsetting notice), blastapi.io (service
    # deprecation), bevm.io / dawninternet.com / web3.storage /
    # a16zcrypto.com / artemis.xyz (redirect to a different or
    # rebranded site), glow.app / paradigm.xyz / manifold.markets
    # / station.money / usual.money / sun.io / goat.network /
    # limitless.exchange / overtime.io / gradient.network /
    # hyperbolic.xyz / dolomite.io / invariant.app / scallop.io
    # / hibachi.xyz / petra.app / polynomial.fi (common-word
    # brand whose .com twin is unreachable, bot-challenged or an
    # unreadable JS shell from here, so it cannot be verified —
    # skipped rather than risk false-positiving a real site),
    # save.finance (brand "save" is too common a word to flag as
    # a token), gas.zip / io.net (brand "gas"/"io" too short and
    # common), mytonwallet.io (redirects to a rebranded wallet
    # while mytonwallet.com is a different wallet extension),
    # cairo-lang.org / bless.network / gmgn.ai / justlend.org /
    # kiloex.io / nodepay.ai / shrapnel.com / thedefiant.io
    # (403 bot challenge), grayscale.com / kalshi.com (429
    # checkpoint), tokocrypto.com (451), xdefi.io (521 origin
    # down), rekku.com (redirects to a domain marketplace),
    # anchor-lang.com / animocabrands.com / coindesk.com /
    # dlnews.com / dragonfly.xyz / hashkey.com / kuru.io /
    # multicoin.capital / natix.network / osl.com / protos.com /
    # theblock.co / bitunix.com / tapbit.com (unreachable on two
    # attempts).
    # Chains / Bitcoin / social
    "aptoslabs.com": "Aptos",
    "ailayer.xyz": "AILayer",
    "arkadeos.com": "Arkade",
    "botanixlabs.com": "Botanix",
    "fractalbitcoin.io": "Fractal Bitcoin",
    "liquid.net": "Liquid Network",
    "worldcoin.org": "Worldcoin",
    "worldcoin.com": "Worldcoin",
    "deso.org": "DeSo",
    "deso.com": "DeSo",
    "hive.io": "Hive",
    "steemit.com": "Steemit",
    "peakd.com": "PeakD",
    "telegram.org": "Telegram",
    # DeFi / DEX / perps / prediction
    "asterdex.com": "Aster",
    "azuro.org": "Azuro",
    "bullx.io": "BullX",
    "cetus.zone": "Cetus",
    "chainflip.io": "Chainflip",
    "exponent.finance": "Exponent",
    "fluxbeam.xyz": "FluxBeam",
    "meson.fi": "Meson",
    "moonshot.money": "Moonshot",
    "nad.fun": "nad.fun",
    "owlto.finance": "Owlto",
    "panora.exchange": "Panora",
    "piperx.xyz": "PiperX",
    "pontem.network": "Pontem",
    "kyber.network": "Kyber Network",
    "derive.xyz": "Derive",
    "pumpbtc.xyz": "PumpBTC",
    "goosefx.io": "GooseFX",
    "squads.so": "Squads",
    "squads.xyz": "Squads",
    "logx.trade": "LogX",
    "logx.network": "LogX",
    "orangex.com": "OrangeX",
    "nexo.com": "Nexo",
    "woo.org": "WOO",
    "renzoprotocol.com": "Renzo",
    "solblaze.org": "SolBlaze",
    "soniclabs.com": "Sonic",
    # Wallets / hardware / Bitcoin services
    "asigna.io": "Asigna",
    "fewcha.app": "Fewcha",
    "klever.io": "Klever",
    "nightly.app": "Nightly",
    "ordinalswallet.com": "Ordinals Wallet",
    "tonkeeper.com": "Tonkeeper",
    "keeperwallet.com": "Keeper Wallet",
    "tronlink.org": "TronLink",
    "zeusln.app": "ZEUS",
    "coinkite.com": "Coinkite",
    "cypherock.com": "Cypherock",
    "ngrave.io": "NGRAVE",
    "river.com": "River",
    "swanbitcoin.com": "Swan Bitcoin",
    # Explorers / infra / data
    "aptosexplorer.com": "Aptos Explorer",
    "tonscan.org": "Tonscan",
    "tonviewer.com": "Tonviewer",
    "xrpscan.com": "XRPScan",
    "taostats.io": "Taostats",
    "taostats.com": "Taostats",
    "drpc.org": "dRPC",
    "shyft.to": "Shyft",
    "triton.one": "Triton",
    "swapkit.dev": "SwapKit",
    "biconomy.io": "Biconomy",
    "fleek.xyz": "Fleek",
    "fleek.sh": "Fleek",
    # Media / security
    "coinbureau.com": "Coin Bureau",
    "rekt.news": "REKT",
    "coinsult.net": "Coinsult",
    "hashlock.com": "Hashlock",
    "paladinsec.co": "Paladin",
    "quillaudits.com": "QuillAudits",
    # Added 2026-12-19 (v1.1.6) — DeFi/DEX/Bitcoin, wallets/
    # infra/identity, media. Every entry below is the project's
    # real official domain (verified live the same day: HTTPS
    # 200 after at most 5 redirects, page title/content naming
    # the project, not parked / for-sale / repurposed); adding
    # one also extends typo-squat and brand-abuse coverage.
    # Redirect twins are listed as official too (bemo.finance
    # lands on bemo.fi, eigenda.xyz on eigencloud.xyz,
    # fixedfloat.com on ff.io, foundationdevices.com on
    # foundation.xyz, freename.io on freename.com,
    # goldilocksdao.io on goldilocks.io, velar.co on
    # velar.com, idena.com on idena.io, falconx.com on
    # falconx.io, sovryn.com and sovryn.app both serve Sovryn),
    # so the redirecting twin is trusted instead of flagged
    # for its own brand. Collision checks done the same day:
    # the .com twin of several of these is a different,
    # established company (arkadiko.com = Arkadiko Horio,
    # bemo.com = BEMO Systems, bitflow.com = BitFlow frame
    # grabbers, chamber.com redirects to Brave, copper.com =
    # Copper CRM, enzyme.com = Enzyme QMS, ff.com = Faraday
    # Future, handshake.com redirects to Shopify, hermetica.com
    # = Hermetica Paris, ledn.com = Les Électriciens du Nord,
    # napier.com = Robert T. Napier, newton.com redirects to
    # Apple, sns.com redirects to Thrive NextGen, snort.org =
    # Snort IDS, unchained.com = Unchained Bitcoin financial
    # services) — all verified live 2026-12-19 and added to
    # BRAND_COLLISIONS below. Parked/for-sale/empty/placeholder
    # twins (alexlab.com, beaverbuild.com, haedal.com,
    # tellor.com for sale; hydration.com may-be-for-sale;
    # bestinslot.com under construction; bitcoinlayers.com,
    # dedust.com, lodestarfinance.com, mellow.com, mezo.com,
    # opengame.com, proofofhumanity.com, stealthex.com empty)
    # are deliberately NOT exempted. A few distinctive
    # coined-name twins do not answer HTTPS from here at all
    # (bonfida.com, brightid.com, giveth.com, goldilocks.com,
    # goldrush.com, hiro.com, metapool.com, miladymaker.com,
    # pikespeak.com, swapzone.com, titanbuilder.com,
    # toros.com, wirex.com, foundation.com, proton.com,
    # signal.com) — the coined label is not a common word an
    # unrelated established company would share, so the project
    # is listed and the silent twin stays flaggable. Two
    # projects are listed under their full display name so an
    # unverified twin is not a brand token (Liminal Custody,
    # LiNEAR Protocol). Dropped after live checks:
    # loopring.org (repurposed to an Indonesian slot-gambling
    # page), saga.xyz / persistence.one / civic.com (pivoted
    # to AI-agent / AI-employee / visitor-identification
    # products), dhedge.org / thalesmarket.io (redirect to the
    # rebranded chamberfi.com / overtime.io — Chamber is
    # listed under its new name instead), clarity-lang.org /
    # sbtc.tech (redirect into Stacks docs/site),
    # summer.fi (winding down, app deactivated), terra.money
    # (TFL shutdown notice), shiden.network / volo.fi (for
    # sale / parked), astria.org (404), earni.fi (404),
    # hyperion.xyz / aurora.dev / primal.net (unreadable JS
    # shells), jupiter.ag (placeholder page, not Jupiter —
    # the real site is jup.ag), human.tech (identity product
    # that does not name the crypto project), rated.network
    # (pivoted to machine reputation), tokenview.io /
    # bitcoinist.com (bot-challenge pages), unifi.xyz /
    # zetamarkets.com / hydration.io (empty pages),
    # conduit.xyz / caldera.xyz / gelato.network / honey.finance
    # / rhino.fi / storm.tg / usecorn.com (common-word brand
    # whose .com twin is unreachable or bot-challenged from
    # here, so it cannot be verified — skipped rather than
    # risk false-positiving a real site), doodles.app /
    # kalshi.com (429 checkpoint), dwf-labs.com / godex.io /
    # hodlhodl.com / justlend.org / octant.app / ordinals.com /
    # paypal.com / pudgypenguins.com / revolut.com /
    # shakepay.com / tokenmetrics.com / xai.games (403 bot
    # challenge), blockchair.com (401), routescan.io (202,
    # empty), spin.fi (402), bsquared.network (567),
    # beincrypto.com / cellana.finance / coinpedia.org /
    # cryptoslate.com / cypher.trade / echoprotocol.xyz /
    # edennetwork.io / hydradx.io / intract.io / kriya.finance
    # / mango.markets / marsprotocol.io / moonriver.network /
    # questn.com / ref.finance / remilia.org / tonic.foundation
    # (unreachable on two attempts).
    # DeFi / DEX / Bitcoin / prediction
    "arkadiko.finance": "Arkadiko",
    "bestinslot.xyz": "Best in Slot",
    "bitflow.finance": "Bitflow",
    "bonfida.org": "Bonfida",
    "dedust.io": "DeDust",
    "enzyme.finance": "Enzyme",
    "evaa.finance": "EVAA",
    "fixedfloat.com": "FixedFloat",
    "ff.io": "FixedFloat",
    "giveth.io": "Giveth",
    "goldilocksdao.io": "Goldilocks",
    "goldilocks.io": "Goldilocks",
    "haedal.xyz": "Haedal",
    "handshake.org": "Handshake",
    "hermetica.fi": "Hermetica",
    "hydration.net": "Hydration",
    "idena.io": "Idena",
    "idena.com": "Idena",
    "interlay.io": "Interlay",
    "lodestarfinance.io": "Lodestar Finance",
    "mellow.finance": "Mellow",
    "napier.finance": "Napier",
    "sns.id": "SNS",
    "stealthex.io": "StealthEX",
    "ston.fi": "STON.fi",
    "swapzone.io": "Swapzone",
    "sx.bet": "SX Bet",
    "tellor.io": "Tellor",
    "tonstakers.com": "Tonstakers",
    "toros.finance": "Toros",
    "velar.co": "Velar",
    "velar.com": "Velar",
    "zestprotocol.com": "Zest Protocol",
    "alexlab.co": "ALEX Lab",
    "bitcoinlayers.org": "Bitcoin Layers",
    "chamberfi.com": "Chamber",
    "linearprotocol.io": "LiNEAR Protocol",
    "lnmarkets.com": "LN Markets",
    "metapool.app": "Meta Pool",
    "mezo.org": "Mezo",
    "sovryn.app": "Sovryn",
    "sovryn.com": "Sovryn",
    "bemo.finance": "Bemo",
    "bemo.fi": "Bemo",
    # Wallets / infra / identity / data
    "b2c2.com": "B2C2",
    "beaverbuild.org": "Beaverbuild",
    "brave.com": "Brave",
    "brightid.org": "BrightID",
    "copper.co": "Copper",
    "discord.com": "Discord",
    "eigenda.xyz": "EigenDA",
    "eigencloud.xyz": "EigenCloud",
    "falconx.io": "FalconX",
    "falconx.com": "FalconX",
    "foundationdevices.com": "Foundation Devices",
    "foundation.xyz": "Foundation Devices",
    "freename.io": "Freename",
    "freename.com": "Freename",
    "goldrush.dev": "GoldRush",
    "hiro.so": "Hiro",
    "ledn.io": "Ledn",
    "liminalcustody.com": "Liminal Custody",
    "newton.co": "Newton",
    "opengame.io": "OpenGame",
    "proofofhumanity.id": "Proof of Humanity",
    "proton.me": "Proton",
    "signal.org": "Signal",
    "snort.social": "Snort",
    "stakingrewards.com": "Staking Rewards",
    "blockstream.info": "Blockstream",
    "pikespeak.ai": "Pikes Peak",
    "titanbuilder.xyz": "Titan Builder",
    "wirexapp.com": "Wirex",
    "youhodler.com": "YouHodler",
    # Media
    "unchainedcrypto.com": "Unchained",
    # Added 2026-12-23 (v1.1.7) — DeFi/perps, chains, wallets/
    # infra/data, exchanges/fintech, media/research. Every
    # entry below is the project's real official domain
    # (verified live the same day: HTTPS 200 after at most 5
    # redirects, page title/content naming the project, not
    # parked / for-sale / repurposed); adding one also extends
    # typo-squat and brand-abuse coverage. Redirect twins are
    # listed as official too (openfort.xyz lands on
    # openfort.io, notco.in on notcoin.org, 1kx.network on
    # 1kx.capital, deepbook.tech on deepbook.xyz,
    # sweateconomy.com on swe.at, plasma.to on plasma.org,
    # morphl2.io on morph.network, yearn.finance on the
    # already-listed yearn.fi), so the redirecting twin is
    # trusted instead of flagged for its own brand. Collision
    # checks done the same day: the .com twin of several of
    # these is a different, established company (degen.com =
    # Degen crypto casino, perena.com = Perena AG investment
    # advisory, exsat.com = EXSAT marine electronics,
    # kiln.com = Kiln coworking, hats.com = hat shop,
    # paradigm.com = Paradigm audio, glow.com = Glow by IXL,
    # plasma.com = Diener electronic plasma treatments,
    # codex.com = Codex International, sense.com = Sense
    # home-energy monitor, maestro.com = Maestro
    # Technologies, swe.com redirects to Ultralife, xyo.com
    # redirects to huh.com), and public.com / osl.com share
    # their label with established sites on other TLDs
    # (public.io = digital public services, public.org =
    # Better Industries, public.app = Indian local-news app,
    # osl.io redirects to the OSU Open Source Lab) — all
    # verified live 2026-12-23 and added to BRAND_COLLISIONS
    # below. Parked/for-sale/empty twins (coinlist.com,
    # yellowcard.com, bananagun.com, reku.com for sale;
    # openfort.com, tonco.com, fearlesswallet.com,
    # ultrasoundmoney.com empty; bitkey.com blank;
    # highlight.com / transient.com domain-marketplace
    # listings; bitquery.com ad-space page; hack.com /
    # sardine.com / purse.com placeholder pages; belo.com
    # 404) are deliberately NOT exempted. A few distinctive
    # coined-name twins do not answer HTTPS from here at all
    # (dolomite.com, ultrasound.com, hibachi.com,
    # scallop.com, notcoin.com, theblock.com, multicoin.com,
    # delphidigital.com, velo.com, deepbook.com,
    # alienxchain.com, zkm.com, yearn.com, morph.com,
    # sommelier.com, velodata.com) — the coined label is not
    # a common word an unrelated established company would
    # share, so the project is listed and the silent twin
    # stays flaggable. Trojan is listed under its full
    # display name (Trojan On Solana) so the bot-challenged
    # trojan.com is not a brand token. Dropped after live
    # checks: avantisfi.com (redirects to the rebranded
    # veranta.xyz), a16zcrypto.com (redirects to
    # a16zfrontier.com), blastapi.io (service-deprecation
    # notice), furucombo.app (app retired), coinlist.com
    # (for sale), sanko.xyz (empty JS shell), io.net (its
    # label "io" is also a TLD token in every .io domain, so
    # listing it would brand-flag every unknown .io site),
    # mint.fun (its label "mint" is a scam word / generic
    # token), ham.fun / variant.fund (common-word brand,
    # twin unverifiable), block.xyz / gamma.io /
    # stride.zone / lemon.me / usual.money / goat.network
    # (common-word brand whose .com twin is unreachable or
    # bot-challenged from here, so it cannot be verified —
    # skipped rather than risk false-positiving a real
    # site), sofi.com / bitrefill.com / luminex.io /
    # defined.fi / beaconcha.in / figment.io / common.xyz /
    # coindesk.com / pluang.com / giottus.com / unocoin.com
    # / cryptoquant.com / coinalyze.net / cryptohopper.com /
    # pionex.com / exolix.com / swapspace.co /
    # wisdomtree.com / coincards.com (403/429 bot
    # challenge), tokocrypto.com (451), oct.network /
    # polkawallet.io (402, deployment disabled),
    # etherchain.org (redirects into beaconcha.in, then
    # 403), vaneck.com (cookie-disabled redirect, empty),
    # grayscale.com (429 checkpoint), exactly.finance /
    # matrixdock.io / hashkey.com / hashkey.global /
    # republic.com / travala.com / crossmint.com /
    # blocknative.com / fuse.io / arch.network /
    # burrow.finance / umee.cc / bedrock.technology /
    # charmverse.io / coinw.com / ripio.com /
    # letsexchange.io / fraxtal.io / kinto.xyz /
    # element.fi (unreachable).
    # DeFi / perps / prediction
    "dolomite.io": "Dolomite",
    "hibachi.xyz": "Hibachi",
    "scallop.io": "Scallop",
    "perena.org": "Perena",
    "tonco.io": "Tonco",
    "archway.io": "Archway",
    "somm.finance": "Sommelier",
    "deepbook.tech": "DeepBook",
    "deepbook.xyz": "DeepBook",
    "plasma.to": "Plasma",
    "plasma.org": "Plasma",
    "morphl2.io": "Morph",
    "morph.network": "Morph",
    "sense.finance": "Sense Finance",
    "yearn.finance": "Yearn",
    "beefy.com": "Beefy",
    # Chains / tokens / NFT / social
    "degen.tips": "Degen",
    "mayaprotocol.com": "Maya Protocol",
    "notco.in": "Notcoin",
    "notcoin.org": "Notcoin",
    "exsat.network": "exSat",
    "tanssi.network": "Tanssi",
    "alienxchain.io": "AlienX",
    "zkm.io": "ZKM",
    "codex.xyz": "Codex",
    "manifold.xyz": "Manifold",
    "highlight.xyz": "Highlight",
    "augur.net": "Augur",
    "collab.land": "Collab.Land",
    "transient.xyz": "Transient Labs",
    "hats.finance": "Hats Finance",
    "sweateconomy.com": "Sweat Economy",
    "swe.at": "Sweat Economy",
    # Wallets / infra / identity / data
    "openfort.xyz": "Openfort",
    "openfort.io": "Openfort",
    "ultrasound.money": "Ultrasound Money",
    "bitkey.world": "Bitkey",
    "fearlesswallet.io": "Fearless Wallet",
    "cronoscan.com": "Cronoscan",
    "bitquery.io": "Bitquery",
    "coinpaprika.com": "CoinPaprika",
    "livecoinwatch.com": "Live Coin Watch",
    "kiln.fi": "Kiln",
    "xyo.network": "XYO",
    "winklink.org": "WINkLink",
    "glow.app": "Glow",
    "sardine.ai": "Sardine",
    # Exchanges / fintech / trading
    "osl.com": "OSL",
    "coinlist.co": "CoinList",
    "public.com": "Public",
    "reku.id": "Reku",
    "belo.app": "Belo",
    "yellowcard.io": "Yellow Card",
    "valr.com": "VALR",
    "chippercash.com": "Chipper Cash",
    "tradingview.com": "TradingView",
    "bitsgap.com": "Bitsgap",
    "coinrule.com": "Coinrule",
    "coincorner.com": "CoinCorner",
    "simplex.com": "Simplex",
    "guardarian.com": "Guardarian",
    "orangefren.com": "OrangeFren",
    "bananagun.io": "Banana Gun",
    "maestrosniper.com": "Maestro",
    "trojanonsolana.com": "Trojan On Solana",
    "purse.io": "Purse",
    "bestchange.com": "BestChange",
    # Media / research / funds
    "theblock.co": "The Block",
    "paradigm.xyz": "Paradigm",
    "multicoin.capital": "Multicoin Capital",
    "1kx.network": "1kx",
    "1kx.capital": "1kx",
    "hack.vc": "Hack VC",
    "delphidigital.io": "Delphi Digital",
    "velo.xyz": "Velo Data",
    # Added 2026-12-27 (v1.1.8) — DeFi/perps, chains/ZK/privacy,
    # wallets/exchanges/fintech, explorers/data, infra/dev/
    # security, NFT/social/DAO, media/funds/mining. Every entry
    # below is the project's real official domain (verified live
    # the same day: HTTPS 200 after at most 5 redirects, page
    # title/content naming the project, not parked / for-sale /
    # repurposed); adding one also extends typo-squat and
    # brand-abuse coverage. Redirect twins are listed as official
    # too (zama.ai lands on zama.org, wealthsimple.io on
    # wealthsimple.com, mantlescan.com on mantlescan.xyz,
    # taikoscan.com on taikoscan.io, hiveblockchain.com on
    # hivedigitaltechnologies.com, offchainlabs.com on
    # offchain.io, matter-labs.io on matterlabs.com,
    # prysmaticlabs.com on offchain.io/prysm, slushpool.com on
    # braiins.com/pool), so the redirecting twin is trusted
    # instead of flagged for its own brand. Collision checks
    # done the same day: the .com twin of several of these is a
    # different, established company (stryke.com = STRYKE
    # innovation studio, garden.com = gardening site, namada.com
    # = international call forwarding, chainsafe.com redirects
    # to Petrochem lubricants, erigon.com = graphic designer,
    # oplabs.com = Orthotics & Prosthetics Labs, stacker.com =
    # Stacker distribution platform, fbg.com = Fringe Benefit
    # Group, nascent.com = NASCENT Technology, spartan.com =
    # Spartan Race, zama.com = ZAMA Industries, variant.com =
    # design tool), and nostr.io is a Nostr short-link service,
    # not the protocol site — all verified live 2026-12-27 and
    # added to BRAND_COLLISIONS below. Parked/for-sale/empty
    # twins (bullet.com / phoenix.com / edge.com / deepdao.com
    # for sale, polyhedra.com brokered, stakely.com /
    # cure53.com / offchain.com / figuremarkets.io empty,
    # dcg.com placeholder, spartangroup.com redirecting to an
    # unrelated page) are deliberately NOT exempted. A few
    # distinctive coined-name twins do not answer HTTPS from
    # here at all (viction.com, conx.com, cysic.com,
    # starkware.com, uniscan.com, worldscan.com, grandine.com,
    # coinfund.com, kenetic.com) — the coined label is not a
    # common word an unrelated established company would share,
    # so the project is listed and the silent twin stays
    # flaggable. Dropped after live checks: pacifica.fi /
    # invariant.app / nil.foundation / cambrian.network /
    # cambrian.org / ackee.xyz (common-word brand whose .com
    # twin is unreachable from here, so it cannot be verified —
    # skipped rather than risk false-positiving a real site),
    # rhino.fi (rhino.com bot-challenged, same reason),
    # agoradesk.com (closed 2024), panoptic.xyz (trading
    # paused, withdrawals only), seitrace.com (archived demo),
    # cyber.co (L2 winding down), artemis.xyz (pivoted to
    # investing), bcap.com (redirects to Bertram Capital),
    # bitfarms.com (redirects to the rebranded keelinfra.com,
    # listed instead), blocktower.com (redirects to the Arca
    # acquisition page), xpla.io (redirects to the rebranded
    # conx.xyz, listed instead), bramah.com (parked),
    # genesis.com (car manufacturer), btc.com (museum, and its
    # label "btc" is a generic token), save.finance (brand
    # "save" too common to flag as a token), stake.fish (its
    # label "stake" is a scam word / generic token),
    # coracle.social / gaianet.ai / maverick.xyz /
    # robotventures.com (empty JS shells), satellite.earth /
    # madlads.com (unreadable JS shells), lemon.me / fountain.fm
    # / iris.to / zap.stream / dba.xyz (common-word brand, twin
    # unverifiable), placeholder.vc (brand too generic),
    # abra.com (abra.io unverifiable), karmahq.xyz (pivoted to
    # nonprofit funding software), loopscale.com / allnodes.com
    # / boundless.xyz / exolix.com / foundrydigital.com /
    # godex.io / kaito.ai / kiloex.io / nftnow.com / tapbit.com
    # / thedefiant.io / tokenmetrics.com / tronscan.org (403 bot
    # challenge), grayscale.com / hylo.so (429 checkpoint),
    # busha.co (451), ellipsis.finance / ironfish.network (402,
    # deployment disabled), trocador.app (503 browser check),
    # routescan.io (202, empty), 3iq.io / archetype.fund /
    # ark-invest.com / bitbuy.ca / btcmarkets.net / coinmena.com
    # / coinsquare.com / coinw.com / cookie.fun / gopax.co.kr /
    # hegic.co / inco.org / keycard.tech / lemniscap.com /
    # martianwallet.xyz / mirana.ventures / nearblocks.io /
    # nethermind.io / newsbtc.com / okcoin.com / onre.finance /
    # primitive.xyz / quidax.com / rabbitx.io / satoshitango.com
    # / swapspace.co / u.today / valkyrieinvestments.com /
    # vaneck.com / wizardswap.io / zisk.technology
    # (unreachable).
    # DeFi / perps / bridges
    "bullet.xyz": "Bullet",
    "stryke.xyz": "Stryke",
    "garden.finance": "Garden",
    "phoenix.trade": "Phoenix",
    # Chains / ZK / privacy
    "namada.net": "Namada",
    "viction.xyz": "Viction",
    "conx.xyz": "CONX",
    "polyhedra.network": "Polyhedra Network",
    "cysic.xyz": "Cysic",
    "arcium.com": "Arcium",
    "zama.ai": "Zama",
    "zama.org": "Zama",
    "starkware.co": "StarkWare",
    # Wallets / exchanges / fintech
    "cakewallet.com": "Cake Wallet",
    "stackwallet.com": "Stack Wallet",
    "edge.app": "Edge Wallet",
    "getarculus.com": "Arculus",
    "coinjar.com": "CoinJar",
    "bitnob.com": "Bitnob",
    "bitunix.com": "Bitunix",
    "localcoinswap.com": "LocalCoinSwap",
    "sideshift.ai": "SideShift",
    "wealthsimple.com": "Wealthsimple",
    "wealthsimple.io": "Wealthsimple",
    "figuremarkets.com": "Figure Markets",
    # Explorers / data / staking
    "mantlescan.xyz": "Mantlescan",
    "mantlescan.com": "Mantlescan",
    "taikoscan.io": "Taikoscan",
    "taikoscan.com": "Taikoscan",
    "uniscan.xyz": "Uniscan",
    "worldscan.org": "Worldscan",
    "stakely.io": "Stakely",
    "slushpool.com": "Braiins Pool",
    # Infra / dev / security
    "chainsafe.io": "ChainSafe",
    "erigon.tech": "Erigon",
    "oplabs.co": "OP Labs",
    "offchainlabs.com": "Offchain Labs",
    "offchain.io": "Offchain",
    "matter-labs.io": "Matter Labs",
    "matterlabs.com": "Matter Labs",
    "prysmaticlabs.com": "Prysmatic Labs",
    "grandine.io": "Grandine",
    "ingonyama.com": "Ingonyama",
    "leastauthority.com": "Least Authority",
    "cure53.de": "Cure53",
    # NFT / social / DAO
    "degods.com": "DeGods",
    "claynosaurz.com": "Claynosaurz",
    "okaybears.com": "Okay Bears",
    "nostr.com": "Nostr",
    "nostr.org": "Nostr",
    "wavlake.com": "Wavlake",
    "stacker.news": "Stacker News",
    "anticapture.com": "Anticapture",
    "deepdao.io": "DeepDAO",
    # Media / funds / mining
    "ambcrypto.com": "AMBCrypto",
    "blockonomi.com": "Blockonomi",
    "cryptonews.com": "CryptoNews",
    "cryptopotato.com": "CryptoPotato",
    "dailyhodl.com": "Daily Hodl",
    "modernconsensus.com": "Modern Consensus",
    "blockchaincapital.com": "Blockchain Capital",
    "coinfund.io": "CoinFund",
    "dcg.co": "Digital Currency Group",
    "fbg.capital": "FBG Capital",
    "kenetic.capital": "Kenetic Capital",
    "nascent.xyz": "Nascent",
    "spartangroup.io": "Spartan",
    "variant.fund": "Variant",
    "proshares.com": "ProShares",
    "riotplatforms.com": "Riot Platforms",
    "viabtc.com": "ViaBTC",
    "mara.com": "MARA",
    "hiveblockchain.com": "HIVE Digital",
    "hivedigitaltechnologies.com": "HIVE Digital",
    "keelinfra.com": "Keel Infrastructure",
}

# Registrable domains that share a brand word with a crypto project but
# belong to a different, established company. The brand check would
# otherwise flag a real site as brand abuse, and the typo-squat check
# would flag it for sitting 1-2 edits from a short official domain
# (sky.com is 2 edits from okx.com, ink.com 2 from ankr.com, sui.com
# 2 from sui.io).
#
# BUG fixed in v1.0.9: before this list, sky.com scored HIGH (50),
# ink.com HIGH (50), and plume.com / mode.com / tempo.com / b3.com /
# celo.com / ondo.com / katana.com / sophon.com MEDIUM (30) — every
# one of them a real site that merely shares a word with a crypto
# brand. Each entry below was verified live 2026-12-09 (HTTP 200,
# real content): sky.com = Sky Group (broadcaster), plume.com = Plume
# (home WiFi), mode.com = Mode Analytics, ink.com = INK (news
# portal), tempo.com = Tempo (software), b3.com = B3 (Brasil Bolsa
# Balcão), sui.com = Suishouji (bookkeeping app), celo.com = CELO,
# ondo.com = ONDO (socks), katana.com = Katana (inventory software),
# sophon.com = SOPHON, stellar.com = Stellar Holdings, manta.com =
# Manta (data), revoke.com = Revoke (data-privacy tool), forta.com =
# Ben Forta. A collision exempts ONLY that brand word on that
# registrable domain: sky-claim.com is still flagged (its registrable
# domain is not listed), uniswap.sky.com is still flagged (a different
# brand in a subdomain), and sky.evil.com is still flagged (a
# different registrable domain). The exempted domain itself is still
# NOT trusted — it is not in KNOWN_OFFICIAL — so it scores LOW /
# caution ("not a known official site"), never trusted. Deliberately
# NOT listed: arc.com / hemi.com (unreachable from here, unverified)
# and golem.com / treasure.com (domain-for-sale pages — flagging a
# parked page that borrows a project brand is correct, not a false
# positive).
BRAND_COLLISIONS = {
    "sky.com": {"sky"},
    "plume.com": {"plume"},
    "mode.com": {"mode"},
    "ink.com": {"ink"},
    "tempo.com": {"tempo"},
    "b3.com": {"b3"},
    "sui.com": {"sui"},
    "celo.com": {"celo"},
    "ondo.com": {"ondo"},
    "katana.com": {"katana"},
    "sophon.com": {"sophon"},
    "stellar.com": {"stellar"},
    "manta.com": {"manta"},
    "revoke.com": {"revoke"},
    "forta.com": {"forta"},
    # Added 2026-12-10 (v1.1.0), all verified live the same day (HTTP
    # 200, real content): sonic.com = Sonic (fiber ISP), zapper.com =
    # Zapper (marketing/payments platform), aptos.com = Aptos
    # (cloud POS/commerce), backpack.com = BackPack (travel),
    # polkadot.com = Polkadot (private messaging app), fetch.com =
    # Fetch (rewards app), dia.com = Dia & Co (clothing), tac.com =
    # Schneider Electric's TAC (redirects to se.com), tron.com = TRON
    # Secure Email, juno.com = Juno (ISP), cash.com = Cash (personal
    # loans), quicksilver.com = Quicksilver Software, enso.com =
    # Stora Enso, gravity.com = Gravity, desmos.com = Desmos Studio
    # (graphing calculator), polkadot.com = Polkadot (private
    # messaging app — NOT the Polkadot network; it was wrongly
    # listed as official since v1.0.5 and is corrected here, see
    # the note at its old entry). cashapp.com serves a
    # Cloudflare challenge from here (content unverified), but it is
    # Cash App's long-standing alternate domain, so it is exempted
    # the same way — still NOT trusted, only not flagged as abuse.
    # Deliberately NOT listed: saga.com / stride.com / persistence.com
    # / plasma.com / arcus.com / meson.com / babylon.com / bitbox.com
    # (unreachable or Cloudflare-challenged from here, unverified) —
    # their chains were skipped from KNOWN_OFFICIAL instead; and
    # neutron.com / sandbox.com / phoenix.com / mantra.com (parked /
    # domain-portfolio pages — flagging them is correct, not a false
    # positive, per the golem.com / treasure.com rule above).
    "sonic.com": {"sonic"},
    "zapper.com": {"zapper"},
    "aptos.com": {"aptos"},
    "backpack.com": {"backpack"},
    "polkadot.com": {"polkadot"},
    "fetch.com": {"fetch"},
    "dia.com": {"dia"},
    "tac.com": {"tac"},
    "tron.com": {"tron"},
    "juno.com": {"juno"},
    "cash.com": {"cash"},
    "cashapp.com": {"cashapp", "cash"},
    "quicksilver.com": {"quicksilver"},
    "enso.com": {"enso"},
    "gravity.com": {"gravity"},
    "desmos.com": {"desmos"},
    # Added 2026-12-11 (v1.1.1), all verified live the same day
    # (HTTP 200, real content): noble.com = Noble Supply (defense
    # logistics), skip.com = Skip, perennial.com = Perennial
    # (wealth management), huma.com = Huma, premia.com = Banco
    # Popular PREMIA, bancor.com = Bancor (accounting firm),
    # equilibria.com = Equilibria (personality), leather.com =
    # San Diego Leather Jacket Factory, frontier.com = Frontier
    # Communications, ctrl.com = CTRL (ERP), cosmostation.com =
    # Cosmostation (cosmetics), hey.com = Basecamp Hey,
    # pixels.com = Pixels (art marketplace), salusec.com =
    # Salusec BV, juicebox.com = Juicebox (AI recruiting),
    # sourcify.com = Sourcify (manufacturing), frame.com =
    # FRAME (dev-tools startup). Deliberately NOT listed:
    # orderly.com / bigtime.com (placeholder pages), backed.com /
    # suiscan.com / xaman.com / parallel.com / getfoundry.com /
    # altlayer.com (empty or single-word pages, unverified),
    # taho.com / abracadabra.com / layerswap.com (for-sale or
    # acquisition-inquiry pages — flagging them is correct, not a
    # false positive, per the golem.com / treasure.com rule),
    # uma.com / kwenta.com / harvest.com / vest.com / mempool.com /
    # simpleswap.com / mercuryo.com / foundation.com / decrypt.com /
    # walletguard.com / starkscan.com (unreachable from here,
    # unverified), bluefin.com / succinct.com / hypernative.com
    # (Cloudflare-challenged, unverified).
    "noble.com": {"noble"},
    "skip.com": {"skip"},
    "perennial.com": {"perennial"},
    "huma.com": {"huma"},
    "premia.com": {"premia"},
    "bancor.com": {"bancor"},
    "equilibria.com": {"equilibria"},
    "leather.com": {"leather"},
    "frontier.com": {"frontier"},
    "ctrl.com": {"ctrl"},
    "cosmostation.com": {"cosmostation"},
    "hey.com": {"hey"},
    "pixels.com": {"pixels"},
    "salusec.com": {"salusec"},
    "juicebox.com": {"juicebox"},
    "sourcify.com": {"sourcify"},
    "frame.com": {"frame"},
    # Added 2026-12-12 (v1.1.2), all verified live the same day
    # (HTTP 200, real content, or a redirect to the real company):
    # boba.com = Boba (baby carriers), rootstock.com = Rootstock
    # Software (ERP), telos.com = Telos (identity solutions),
    # lista.com = LISTA (industrial equipment), lombard.com =
    # Lombard Asset Finance (redirects to lombard.co.uk),
    # stader.com = StaderArt (blog), echelon.com = EnOcean
    # (redirect), amnis.com = Cytek Biosciences (redirect),
    # turbos.com = OEM turbos, aftermath.com = Aftermath
    # (cleanup services), chorus.com = Chorus (AI employees),
    # wagmi.com = Wagmi (a DEX, not the wagmi library),
    # particle.com = Beckman Coulter (redirect), ponder.com =
    # Ponder (sports flooring), strike.com = STRIKE (lifestyle
    # brand), blink.com = Amazon Blink (redirects to
    # blinkforhome.com), fold.com = Amicus Therapeutics
    # (redirect). Deliberately NOT listed: stakewise.com /
    # zerodev.com / nunchuk.com / solidity.com / joule.com /
    # polychain.com (parked, for-sale or coming-soon pages —
    # flagging them is correct, not a false positive, per the
    # golem.com / treasure.com rule above), naviprotocol.com /
    # thala.com / viem.com / pimlico.com / zaif.com / relai.com /
    # cashu.com / railgun.com / witnet.com / virtuals.com /
    # bonkbot.com / bobanetwork.com / listadao.com /
    # chorusone.com / virtualsprotocol.com (empty placeholder
    # pages, unverified), morph.com / goat.com / wax.com /
    # archway.com / polynomial.com / ipor.com / contango.com /
    # dolomite.com / wildcat.com / hibachi.com / cetus.com /
    # scallop.com / haedal.com / biconomy.com / paradigm.com /
    # multicoin.com / tellor.com / elfi.com / panora.com /
    # drpc.com / particlenetwork.com / joulefinance.com /
    # amnisfinance.com (unreachable or bot-challenged from here,
    # unverified) — their projects were skipped from
    # KNOWN_OFFICIAL instead, or listed under a shorter display
    # name so the unverified twin is not a brand token (Particle,
    # Polychain, Joule, Amnis).
    "boba.com": {"boba"},
    "rootstock.com": {"rootstock"},
    "telos.com": {"telos"},
    "lista.com": {"lista"},
    "lombard.com": {"lombard"},
    "stader.com": {"stader"},
    "echelon.com": {"echelon"},
    "amnis.com": {"amnis"},
    "turbos.com": {"turbos"},
    "aftermath.com": {"aftermath"},
    "chorus.com": {"chorus"},
    "wagmi.com": {"wagmi"},
    "particle.com": {"particle"},
    "ponder.com": {"ponder"},
    "strike.com": {"strike"},
    "blink.com": {"blink"},
    "fold.com": {"fold"},
    # Added 2026-12-13 (v1.1.3), all verified live the same day
    # (HTTPS 200, real content, or a redirect to the real
    # company): dimo.com = DIMO Corp (military aircraft parts),
    # ritual.com = Ritual (vitamins), stakestone.com = Stake
    # Stone (marble/stone works), spectra.com = Spectra (server
    # maintenance), kodiak.com = Kodiak Sciences (retinal
    # therapies), canaan.com = Canaan Partners (venture
    # capital), luxor.com redirects to MGM's Luxor hotel,
    # dfns.com = DFNS (shoe/sportswear care), radix.com = Radix
    # (multifamily software — the "radix" brand comes from the
    # project name, its site is radixdlt.com), bitwise.com =
    # Bitwise Solutions (the "bitwise" brand comes from the
    # project name, its site is bitwiseinvestments.com),
    # offthegrid.com = Off the Grid (food-truck events — the
    # "offthegrid" brand comes from the project name, its site
    # is gameoffthegrid.com), galaxydigital.com = Galaxy Digital
    # (volunteer-management software — the "galaxydigital"
    # brand comes from the project name, its site is
    # galaxy.com). Deliberately NOT listed: citrea.com /
    # bitlayer.com / spiko.com / ekubo.com / term.com /
    # babylonlabs.com (parked, for-sale or marketplace pages —
    # flagging them is correct, not a false positive, per the
    # golem.com / treasure.com rule above), acala.com /
    # alephium.com / olas.com / pell.com / satlayer.com /
    # ariesmarkets.com / infrared.com / mevblocker.com /
    # nodereal.com (empty placeholder pages, unverified),
    # kadena.com / vara.com / fragmetric.com /
    # mercadobitcoin.com / ndax.com / triv.com /
    # sigmaprime.com / ethstaker.com / basepaint.com /
    # flexa.com / espressosystems.com (do not answer HTTPS
    # from here, unverified — their coined labels are not
    # common words, so their projects were listed and the
    # silent twins stay flaggable).
    "dimo.com": {"dimo"},
    "ritual.com": {"ritual"},
    # "ton" too: the glued check reads "stakes"+"ton"+"e" in
    # stakestone.com as TON glued to the scam word "stake".
    # "ston" too (v1.1.6, STON.fi added): the same token reads
    # as "stake"+"ston"+"e", STON glued to "stake".
    "stakestone.com": {"stakestone", "ton", "ston"},
    "spectra.com": {"spectra"},
    "kodiak.com": {"kodiak"},
    "canaan.com": {"canaan"},
    "luxor.com": {"luxor"},
    "dfns.com": {"dfns"},
    "radix.com": {"radix"},
    "bitwise.com": {"bitwise"},
    "offthegrid.com": {"offthegrid"},
    "galaxydigital.com": {"galaxydigital"},
    # Added 2026-12-14 (v1.1.4), all verified live the same day
    # (HTTPS 200, real content, or a redirect to the real
    # company): bifrost.com = Bifrost (cloud gaming),
    # equilibrium.com = Equilibrium (enterprise AI content
    # automation), composable.com = composable commerce
    # (Orium), heima.com = Heima (appliance replacement parts),
    # dash.com redirects to P&G's Dash detergent site,
    # grin.com = GRIN (self-publishing), nexus.com = Amphenol
    # NEXUS (telecom manufacturing), sentient.com = Sentient
    # Jet (private jet cards), streamr.com = Streamr
    # (serverless video platform), credix.com = Credix (cards
    # and payment services), edgex.com = EdgeX (asset
    # tracking / RTLS), falcon.com = Falcon (agent platform —
    # the "falcon" brand comes from the project name, its site
    # is falcon.finance), avant.com = Avant (personal loans —
    # the "avant" brand comes from the project name, its site
    # is avantprotocol.com), taurus.com = Taurus Software
    # (the "taurus" brand comes from the project name, its
    # site is taurushq.com), cryptopunks.com = CryptoPunks fan
    # website, framework.com = Framework / FRED computer
    # language, notabene.com = Nota Bene. Deliberately NOT
    # listed: darwinia.com (default WordPress blog placeholder),
    # levana.com / shadeprotocol.com / infrared.com /
    # carbondefi.com / 0g.com / stable.com / bisq.com /
    # nownodes.com (empty placeholder pages, unverified),
    # suilend.com / firo.com / axiom.com (for-sale or
    # acquisition pages — flagging them is correct, not a
    # false positive, per the golem.com / treasure.com rule
    # above), mindnetwork.com (parked, inquiries page),
    # beam.com (under-construction page), subscan.com (202,
    # empty), brevis.com / herodotus.com / saharalabs.com /
    # openledger.com / bucketprotocol.com / typus.com /
    # flowx.com / layerbank.com / securitize.com /
    # cumberland.com / ambergroup.com / getblock.com /
    # gnosisscan.com / damus.com (do not answer HTTPS from
    # here, unverified — their coined labels are not common
    # words, so their projects were listed and the silent
    # twins stay flaggable).
    "bifrost.com": {"bifrost"},
    "equilibrium.com": {"equilibrium"},
    "composable.com": {"composable"},
    "heima.com": {"heima"},
    "dash.com": {"dash"},
    "grin.com": {"grin"},
    "nexus.com": {"nexus"},
    "sentient.com": {"sentient"},
    "streamr.com": {"streamr"},
    "credix.com": {"credix"},
    "edgex.com": {"edgex"},
    "falcon.com": {"falcon"},
    "avant.com": {"avant"},
    "taurus.com": {"taurus"},
    "cryptopunks.com": {"cryptopunks"},
    "framework.com": {"framework"},
    "notabene.com": {"notabene"},
    # Added 2026-12-15 (v1.1.5), all verified live the same day
    # (HTTPS 200, real content, or a redirect to the real
    # company): exponent.com = Exponent (scientific/engineering
    # consulting), hive.com = Hive (project-management
    # software), nad.com = NAD.com (supplement/aging news — the
    # "nad" brand comes from nad.fun), pontem.com = Pontem
    # Software, rekt.com = Rekt (clean-energy drink),
    # triton.com = Triton, woo.com redirects to WooCommerce
    # (the "woo" brand comes from woo.org), liquid.com = Liquid
    # (Quoine PTE, the old exchange — not the Liquid Network),
    # paladin.com redirects to Arkema, zeus.com redirects to
    # Ivanti (the "zeus" brand comes from zeusln.app/zeusln.com),
    # squads.com = Squads (by Squads). Deliberately NOT listed:
    # fluxbeam.com / meson.com / nightly.com / derive.com
    # (empty placeholder pages, unverified), d8x.com / vyper.com
    # (for-sale pages — flagging them is correct, not a false
    # positive, per the golem.com / treasure.com rule above),
    # telegram.com (402 access-restricted, unverified — the
    # "telegram" brand is distinctive enough that the silent
    # twin stays flaggable), asigna.com / azuro.com / bullx.com
    # / cetus.com / chainflip.com / coinsult.com / klever.com /
    # owlto.com / panora.com / piperx.com / paladinsec.com /
    # tonscan.com / tronlink.com / shyft.com / solblaze.com /
    # swapkit.com / fleek.com / pumpbtc.com / goosefx.com (do
    # not answer HTTPS from here, unverified — their coined
    # labels are not common words, so their projects were listed
    # and the silent twins stay flaggable).
    "exponent.com": {"exponent"},
    "hive.com": {"hive"},
    "nad.com": {"nad"},
    "pontem.com": {"pontem"},
    "rekt.com": {"rekt"},
    "triton.com": {"triton"},
    "woo.com": {"woo"},
    "liquid.com": {"liquid"},
    "paladin.com": {"paladin"},
    "zeus.com": {"zeus"},
    "squads.com": {"squads"},
    # Added 2026-12-19 (v1.1.6), all verified live the same
    # day (HTTPS 200, real content, or a redirect to the real
    # company): arkadiko.com = Arkadiko Horio, bemo.com =
    # BEMO Systems (metal building envelopes), bitflow.com =
    # BitFlow frame grabbers, chamber.com redirects to Brave,
    # copper.com = Copper CRM, enzyme.com = Enzyme QMS
    # software, ff.com = Faraday Future, handshake.com
    # redirects to Shopify, hermetica.com = Hermetica Paris,
    # ledn.com = Les Électriciens du Nord, napier.com =
    # Robert T. Napier, newton.com redirects to Apple,
    # sns.com redirects to Thrive NextGen, snort.org = Snort
    # network intrusion detection (the "snort" brand comes
    # from snort.social, the Nostr client), unchained.com =
    # Unchained Bitcoin financial services (the "unchained"
    # brand comes from unchainedcrypto.com, the media site).
    # Deliberately NOT listed: alexlab.com / beaverbuild.com /
    # haedal.com / tellor.com (for-sale pages),
    # hydration.com (may-be-for-sale page), bestinslot.com
    # (under-construction page), bitcoinlayers.com /
    # dedust.com / lodestarfinance.com / mellow.com /
    # mezo.com / opengame.com / proofofhumanity.com /
    # stealthex.com (empty placeholder pages, unverified) —
    # flagging them is correct, not a false positive, per the
    # golem.com / treasure.com rule above; bonfida.com /
    # brightid.com / giveth.com / goldilocks.com /
    # goldrush.com / hiro.com / metapool.com /
    # miladymaker.com / pikespeak.com / swapzone.com /
    # titanbuilder.com / toros.com / wirex.com /
    # foundation.com / proton.com / signal.com (do not answer
    # HTTPS from here, unverified — their coined labels are
    # not common words, so their projects were listed and the
    # silent twins stay flaggable).
    "arkadiko.com": {"arkadiko"},
    "bemo.com": {"bemo"},
    "bitflow.com": {"bitflow"},
    "chamber.com": {"chamber"},
    "copper.com": {"copper"},
    "enzyme.com": {"enzyme"},
    "ff.com": {"ff"},
    "handshake.com": {"handshake"},
    "hermetica.com": {"hermetica"},
    "ledn.com": {"ledn"},
    "napier.com": {"napier"},
    "newton.com": {"newton"},
    "sns.com": {"sns"},
    "snort.org": {"snort"},
    "unchained.com": {"unchained"},
    # Added 2026-12-23 (v1.1.7), all verified live the same
    # day (HTTPS 200, real content, or a redirect to the real
    # company): degen.com = Degen crypto casino (the "degen"
    # brand comes from degen.tips, the Base community coin),
    # perena.com = Perena AG investment advisory, exsat.com
    # = EXSAT marine electronics, kiln.com = Kiln coworking
    # spaces, hats.com = hat shop (the "hats" brand comes
    # from hats.finance), paradigm.com = Paradigm audio,
    # glow.com = Glow by IXL, plasma.com = Diener electronic
    # plasma treatments, codex.com = Codex International
    # Technology Leaders' Network, sense.com = Sense
    # home-energy monitor, maestro.com = Maestro
    # Technologies (the "maestro" brand comes from
    # maestrosniper.com), swe.com redirects to Ultralife
    # Corporation (the "swe" brand comes from swe.at),
    # xyo.com redirects to huh.com, public.io = digital
    # public services / public.org = Better Industries /
    # public.app = Indian local-news app (the "public" brand
    # comes from public.com, the investing app), osl.io
    # redirects to the OSU Open Source Lab (the "osl" brand
    # comes from osl.com, the exchange). Deliberately NOT
    # listed: coinlist.com / yellowcard.com /
    # bananagun.com / reku.com (for-sale pages),
    # openfort.com / tonco.com / fearlesswallet.com /
    # ultrasoundmoney.com (empty placeholder pages),
    # bitkey.com (blank), highlight.com / transient.com
    # (domain-marketplace listings), bitquery.com (ad-space
    # page), hack.com / sardine.com / purse.com
    # (placeholder pages), belo.com (404), tanssi.com
    # (unreadable WordPress shell, unverified) — flagging
    # them is correct, not a false positive, per the
    # golem.com / treasure.com rule above; dolomite.com /
    # ultrasound.com / hibachi.com / scallop.com /
    # notcoin.com / theblock.com / multicoin.com /
    # delphidigital.com / velo.com / deepbook.com /
    # alienxchain.com / zkm.com / yearn.com / morph.com /
    # sommelier.com / velodata.com (do not answer HTTPS
    # from here, unverified — their coined labels are not
    # common words, so their projects were listed and the
    # silent twins stay flaggable).
    "degen.com": {"degen"},
    "perena.com": {"perena"},
    "exsat.com": {"exsat"},
    "kiln.com": {"kiln"},
    "hats.com": {"hats"},
    "paradigm.com": {"paradigm"},
    "glow.com": {"glow"},
    "plasma.com": {"plasma"},
    "codex.com": {"codex"},
    "sense.com": {"sense"},
    "maestro.com": {"maestro"},
    "swe.com": {"swe"},
    "xyo.com": {"xyo"},
    "public.io": {"public"},
    "public.org": {"public"},
    "public.app": {"public"},
    "osl.io": {"osl"},
    # Added 2026-12-27 (v1.1.8), all verified live the same
    # day (HTTPS 200, real content, or a redirect to the real
    # company): stryke.com = STRYKE innovation studio,
    # garden.com = gardening site (the "garden" brand comes
    # from garden.finance, the Bitcoin bridge), namada.com =
    # international call forwarding, chainsafe.com redirects
    # to Petrochem lubricants, erigon.com = graphic designer,
    # oplabs.com redirects to Orthotics & Prosthetics Labs,
    # stacker.com = Stacker distribution platform (the
    # "stacker" brand comes from stacker.news), fbg.com =
    # Fringe Benefit Group (the "fbg" brand comes from
    # fbg.capital), nascent.com = NASCENT Technology,
    # spartan.com = Spartan Race (the "spartan" brand comes
    # from spartangroup.io), zama.com = ZAMA Industries
    # Singapore, variant.com = design tool (the "variant"
    # brand comes from variant.fund), nostr.io = Nostr
    # short-link service (not the protocol site). Deliberately
    # NOT listed: bullet.com / phoenix.com / edge.com /
    # deepdao.com (for-sale pages), polyhedra.com (brokered
    # domain), stakely.com / cure53.com / offchain.com /
    # figuremarkets.io (empty placeholder pages), dcg.com
    # (placeholder page), spartangroup.com (redirects to an
    # unrelated page) — flagging them is correct, not a false
    # positive, per the golem.com / treasure.com rule above;
    # viction.com / conx.com / cysic.com / starkware.com /
    # uniscan.com / worldscan.com / grandine.com /
    # coinfund.com / kenetic.com (do not answer HTTPS from
    # here, unverified — their coined labels are not common
    # words, so their projects were listed and the silent
    # twins stay flaggable).
    "stryke.com": {"stryke"},
    "garden.com": {"garden"},
    "namada.com": {"namada"},
    "chainsafe.com": {"chainsafe"},
    "erigon.com": {"erigon"},
    "oplabs.com": {"oplabs"},
    "stacker.com": {"stacker"},
    "fbg.com": {"fbg"},
    "nascent.com": {"nascent"},
    "spartan.com": {"spartan"},
    "zama.com": {"zama"},
    "variant.com": {"variant"},
    "nostr.io": {"nostr"},
}

# TLDs abused in phishing far more often than average (APWG / Spamhaus /
# Interisle data). Additions 2026-12-03 (v1.0.2): .cfd/.xin/.bond/.cc/.shop/
# .pro/.qpon/.garden/.digital/.vip are all in Spamhaus/Interisle worst-lists
# (e.g. .cfd 17.5% of its zone listed, .xin worst per-capita phishing
# score, .pro 1,200 phishing domains per 10k); .club/.store/.space/.website/
# .tech/.press/.host/.monster/.art/.fan/.love/.wiki/.ink were already in
# CENTRALNIC_TLDS below — the two lists are now aligned; .link/.lol/.uno/
# .one/.casa/.pw are cheap bulk-registration TLDs that recur in abuse data.
# Additions 2026-12-04 (v1.0.3): .beer (Interisle Phishing Trends Feb–Apr
# 2026: credential-theft attacks impersonating well-known brands, same
# ~1-in-5 rate class as .garden), .biz (top-6 gTLD for phishing counts in
# Interisle/Cybercrime Information Center 2026 data), .asia (top-6 gTLD for
# spam in the same data), .su (long-documented unregulated ccTLD, frequent
# phishing/malware host). Deliberately NOT added: .cn/.ru/.co/.me — high
# abuse counts but overwhelmingly legitimate registrations, so flagging
# them would drown the signal in noise.
# Additions 2026-12-05 (v1.0.4): .pics (24 phishing domains in the
# OCODATA 26 Nov 2026 set), .help and .world (17 toll-scam-text domains
# each in the same 30-day set), .luxe (highest abuse share in the
# Q-Feeds Dec 2026 snapshot), .cloud (217 new malicious domains in
# 30 days, Q-Feeds Dec 2026). Deliberately NOT added: .dev — fake-AI
# sites sit on it at 4.6x the normal rate (OCODATA), but it is also a
# major legitimate developer namespace, so flagging it would drown the
# signal the same way .cn/.ru/.co/.me would.
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "fit", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "live", "info", "online", "site", "fun", "icu", "cyou",
    "work", "rest", "cam", "sbs", "quest", "mom", "lat", "bar", "party",
    "trade", "review", "country", "kim", "men", "bid", "win", "loan",
    "racing", "stream", "date", "faith", "cricket", "accountant", "science",
    "shop", "link", "club", "store", "space", "website", "tech", "press",
    "host", "monster", "pro", "art", "fan", "love", "wiki", "ink", "lol",
    "uno", "vip", "one", "bond", "casa", "pw", "cc", "cfd", "xin", "qpon",
    "garden", "digital", "beer", "biz", "asia", "su",
    "pics", "help", "world", "luxe", "cloud",
    # Additions 2026-12-06 (v1.0.5): cheap bulk-registration TLDs that
    # recur in 2026 phishing reports — .tattoo/.guide/.services/
    # .solutions/.support (fake-support and giveaway pages), .gdn/.run/
    # .wang (high-volume cheap registrations in spam feeds).
    # Deliberately NOT added: .to — high abuse counts but also the home
    # of legit short domains (across.to is itself a known official
    # domain here), so flagging it would drown the signal.
    "tattoo", "guide", "services", "solutions", "support", "gdn", "run",
    "wang",
    # Additions 2026-12-07 (v1.0.6): cheap bulk-registration TLDs that
    # recur in abuse feeds — .ooo is in Apache SpamAssassin's
    # suspicious-TLD rules; .best/.plus/.red/.blue/.pink/.black/.gold
    # are the same sub-$2 first-year class that dominates Spamhaus /
    # Interisle abuse rankings alongside the TLDs already listed.
    "best", "plus", "ooo", "red", "blue", "pink", "black", "gold",
    # Additions 2026-12-08 (v1.0.7): cheap bulk-registration TLDs
    # that recur in 2026 phishing reports — .guru/.ninja/.rocks/
    # .cool/.today/.agency/.cheap/.download (malware-distribution
    # pages), .email (fake-webmail phishing), .sucks/.fail/.wtf
    # (sub-$2 joke TLDs that dominate throwaway scam domains).
    # Deliberately NOT added: .network — high abuse counts but also
    # the home of many legit crypto projects (avax.network,
    # celestia.org aside, chain.link's peers live there), so
    # flagging it would drown the signal.
    "guru", "ninja", "rocks", "cool", "today", "email", "agency",
    "cheap", "download", "sucks", "fail", "wtf",
    # Additions 2026-12-09 (v1.0.8): cheap bulk-registration TLDs
    # that recur in 2026 phishing reports — .systems/.global/
    # .international/.homes/.city/.earth/.center/.company/.group/
    # .team/.pub/.life (sub-$2 first-year class, same abuse profile
    # as the TLDs already listed).
    # Deliberately NOT added: .zone — high abuse counts but also the
    # home of legit crypto projects (osmosis.zone, stargaze.zone,
    # penumbra.zone, daodao.zone are known official domains here),
    # so flagging it would drown the signal the same way .network
    # would.
    "systems", "global", "international", "homes", "city", "earth",
    "center", "company", "group", "team", "pub", "life",
    # Additions 2026-12-09 (v1.0.9): cheap bulk-registration TLDs
    # that recur in 2026 phishing reports — .tube/.video/.audio/
    # .photo/.photos (media TLDs, sub-$2 first-year class),
    # .directory/.enterprises/.holdings/.ventures (cheap business
    # TLDs), .bet/.casino/.poker (gambling TLDs, high abuse share
    # in Spamhaus data), .xxx (adult TLD, spam-heavy), .sale/
    # .deals (promo TLDs that recur in fake-giveaway domains),
    # .games (cheap gaming TLD used in fake-game/airdrop scams).
    # Deliberately NOT added: .domains — it is the home of
    # ens.domains, a known official domain here (the early return
    # protects it, but flagging its TLD would still be noise);
    # .app/.dev — major legitimate developer namespaces.
    "tube", "video", "audio", "photo", "photos", "directory",
    "enterprises", "holdings", "ventures", "bet", "casino",
    "poker", "xxx", "sale", "deals", "games",
    # Additions 2026-12-10 (v1.1.0): cheap bulk-registration TLDs
    # that recur in 2026 phishing/giveaway reports — .discount/
    # .promo (promo TLDs, same class as .sale/.deals), .porn (adult
    # TLD, spam-heavy like .xxx), .rip (abuse-prone short TLD),
    # .delivery/.events/.expert/.flights/.tours/.voyage (cheap
    # travel/event TLDs used in fake-ticket/giveaway domains),
    # .fund (fake-fund/grant scams), .gifts (fake-gift claims),
    # .news (cheap news-lookalike TLD), .pet (cheap pet-scam TLD),
    # .tax (fake tax-refund pages), .tips (fake tip/reward pages).
    # Deliberately NOT added: .zone/.network — major legitimate
    # namespaces and home to real crypto projects.
    "discount", "promo", "porn", "rip", "delivery", "events",
    "expert", "flights", "fund", "gifts", "news", "pet", "tax",
    "tips", "tours", "voyage",
    # Additions 2026-12-11 (v1.1.1): cheap bulk-registration TLDs
    # that recur in 2026 phishing/giveaway reports — .exchange/
    # .finance/.money/.cash/.credit/.loans (fake-exchange and
    # fake-finance/loan pages), .market (fake-market pages),
    # .gift (fake-gift claims, same class as .gifts), .coupons/
    # .gives/.gratis/.bargains (promo/coupon TLDs that recur in
    # fake-giveaway domains), .dating/.singles/.chat/.webcam
    # (cheap social/dating TLDs used in fake-support and romance-
    # scam pages). Deliberately NOT added: .zone/.network —
    # still major legitimate namespaces and home to real crypto
    # projects; .app/.dev — major legitimate developer namespaces.
    "exchange", "finance", "money", "cash", "credit", "loans",
    "market", "gift", "coupons", "dating", "singles", "chat",
    "gives", "gratis", "bargains", "webcam",
    # Additions 2026-12-12 (v1.1.2): cheap bulk-registration TLDs
    # that recur in 2026 phishing/giveaway reports — .insurance/
    # .investments/.financial/.mortgage (fake-finance and
    # fake-insurance pages, same class as .finance/.credit),
    # .travel/.rentals/.holiday/.properties (cheap travel and
    # property TLDs used in fake-ticket and fake-listing domains,
    # same class as .flights/.tours), .attorney/.lawyer/.clinic/
    # .fitness (cheap professional-service TLDs used in
    # fake-support pages), .photography/.camera (media TLDs,
    # same class as .photo/.photos), .mobi/.name (legacy cheap
    # bulk-registration TLDs). Deliberately NOT added:
    # .zone/.network — still major legitimate namespaces and
    # home to real crypto projects; .capital — home of
    # polychain.capital, a known official domain here.
    "mobi", "name", "travel", "rentals", "holiday", "properties",
    "mortgage", "insurance", "investments", "financial",
    "attorney", "lawyer", "clinic", "fitness", "photography",
    "camera",
    # Additions 2026-12-13 (v1.1.3): cheap bulk-registration TLDs
    # that recur in 2026 phishing/giveaway reports —
    # .accountants/.legal/.management/.marketing/.builders/
    # .contractors/.plumbing/.cleaning (cheap professional-
    # service TLDs used in fake-support pages, same class as
    # .attorney/.lawyer/.clinic), .estate/.autos (cheap property
    # and auto TLDs used in fake-listing domains, same class as
    # .properties/.rentals), .fyi/.surf/.beauty/.fashion/
    # .coffee/.tickets (cheap lifestyle/event TLDs used in
    # fake-ticket and fake-giveaway domains, same class as
    # .events/.flights). Deliberately NOT added: .zone/.network
    # — still major legitimate namespaces and home to real
    # crypto projects; .consulting — home of abdk.consulting, a
    # known official domain here.
    "accountants", "legal", "management", "marketing",
    "builders", "fyi", "surf", "beauty", "fashion", "coffee",
    "tickets", "contractors", "plumbing", "cleaning", "autos",
    "estate",
    # Additions 2026-12-14 (v1.1.4): cheap bulk-registration
    # TLDs that recur in 2026 phishing/giveaway reports —
    # .boutique/.cafe/.camp/.clothing/.dance/.dog (cheap
    # lifestyle TLDs used in fake-giveaway domains, same class
    # as .beauty/.fashion/.coffee), .care/.dental (cheap
    # professional-service TLDs used in fake-support pages,
    # same class as .clinic/.fitness), .codes/.contact/
    # .courses/.express/.forsale (cheap promo/action TLDs that
    # recur in fake-claim and fake-shop domains, same class as
    # .promo/.sale/.deals), .construction/.equipment/.farm
    # (cheap trade TLDs used in fake-listing domains, same
    # class as .builders/.contractors/.autos). Deliberately
    # NOT added: .zone/.network — still major legitimate
    # namespaces and home to real crypto projects; .media/
    # .social/.software/.security/.studio — major legitimate
    # namespaces where flagging would drown the signal.
    "boutique", "cafe", "camp", "care", "clothing", "codes",
    "construction", "contact", "courses", "dance", "dental",
    "dog", "equipment", "express", "farm", "forsale",
    # Additions 2026-12-15 (v1.1.5): cheap bulk-registration
    # TLDs that recur in 2026 phishing/giveaway reports —
    # .fans/.football/.show/.movie/.gallery (cheap
    # entertainment TLDs used in fake-ticket and fake-stream
    # domains, same class as .tickets/.video/.photo),
    # .computer/.town/.land/.house/.apartments/.rent (cheap
    # generic/property TLDs used in fake-listing domains, same
    # class as .homes/.estate/.rentals), .cards/.style/.shoes
    # (cheap retail TLDs used in fake-shop domains, same class
    # as .boutique/.clothing/.fashion), .pizza/.kitchen (cheap
    # food TLDs used in fake-order domains, same class as
    # .cafe/.coffee). Deliberately NOT added: .zone/.network —
    # still major legitimate namespaces and home to real
    # crypto projects; .media/.social/.software/.security/
    # .studio — major legitimate namespaces where flagging
    # would drown the signal; .capital/.markets — home of
    # known official domains here (polychain.capital,
    # zeta.markets).
    "fans", "football", "show", "movie", "gallery",
    "computer", "town", "land", "house", "apartments",
    "rent", "cards", "style", "shoes", "pizza", "kitchen",
    # Additions 2026-12-19 (v1.1.6): cheap bulk-registration
    # TLDs that recur in 2026 phishing/giveaway reports —
    # .golf/.tennis/.soccer/.hockey/.fishing (cheap sport
    # TLDs used in fake-ticket and fake-stream domains, same
    # class as .football/.fans), .flowers/.jewelry/.toys
    # (cheap retail TLDs used in fake-shop domains, same
    # class as .boutique/.shoes/.cards), .yoga/.spa/.salon
    # (cheap lifestyle TLDs used in fake-booking domains,
    # same class as .beauty/.fashion/.fitness), .solar/
    # .furniture/.tools/.auto (cheap trade TLDs used in
    # fake-listing domains, same class as .equipment/
    # .construction/.autos), .wine (cheap food/drink TLD
    # used in fake-order domains, same class as .cafe/
    # .coffee/.pizza). Deliberately NOT added: .zone/.network
    # — still major legitimate namespaces and home to real
    # crypto projects; .media/.social/.software/.security/
    # .studio/.health/.energy/.music/.law — major legitimate
    # namespaces where flagging would drown the signal;
    # .capital/.markets — home of known official domains
    # here (polychain.capital, zeta.markets).
    "golf", "tennis", "soccer", "hockey", "fishing",
    "flowers", "jewelry", "toys", "yoga", "spa", "salon",
    "solar", "furniture", "tools", "auto", "wine",
    # Additions 2026-12-23 (v1.1.7): cheap bulk-registration
    # TLDs that recur in 2026 phishing/giveaway reports —
    # .auction/.bingo/.cab/.limo (cheap generic TLDs used in
    # fake-listing and fake-booking domains, same class as
    # .forsale/.rentals/.tickets), .catering/.florist/
    # .recipes (cheap food TLDs used in fake-order domains,
    # same class as .cafe/.coffee/.pizza/.kitchen),
    # .condos/.cruises (cheap property/travel TLDs used in
    # fake-listing domains, same class as .apartments/
    # .rent/.voyage), .diamonds/.hair (cheap retail/lifestyle
    # TLDs used in fake-shop and fake-booking domains, same
    # class as .jewelry/.shoes/.salon), .futbol/.guitars/
    # .hiphop/.horse/.motorcycles (cheap hobby/sport TLDs
    # used in fake-ticket and fake-stream domains, same
    # class as .football/.fans/.fishing). Deliberately NOT
    # added: .zone/.network — still major legitimate
    # namespaces and home to real crypto projects; .media/
    # .social/.software/.security/.studio/.health/.energy/
    # .music/.law — major legitimate namespaces where
    # flagging would drown the signal; .capital/.markets —
    # home of known official domains here (polychain.capital,
    # zeta.markets, multicoin.capital, 1kx.capital).
    "auction", "bingo", "cab", "catering", "condos",
    "cruises", "diamonds", "florist", "futbol", "guitars",
    "hair", "hiphop", "horse", "limo", "motorcycles",
    "recipes",
    # Additions 2026-12-27 (v1.1.8): cheap bulk-registration
    # TLDs that recur in 2026 phishing/giveaway reports —
    # .actor/.band/.bike/.boats/.cars (cheap hobby TLDs used
    # in fake-listing domains, same class as .guitars/
    # .motorcycles/.horse), .airforce/.army/.democrat (cheap
    # identity TLDs used in impersonation domains, same class
    # as .fan/.fans), .careers/.college/.degree/.engineer
    # (cheap credential TLDs used in fake-job and fake-course
    # domains, same class as .courses/.expert), .christmas
    # (seasonal TLD used in fake-gift domains, same class as
    # .gift/.gifts), .claims/.direct/.exposed (cheap generic
    # TLDs used in fake-claim and fake-notice domains, same
    # class as .forsale/.support). Deliberately NOT added:
    # .zone/.network — still major legitimate namespaces and
    # home to real crypto projects; .media/.social/.software/
    # .security/.studio/.health/.energy/.music/.law — major
    # legitimate namespaces where flagging would drown the
    # signal; .capital/.markets — home of known official
    # domains here (polychain.capital, zeta.markets,
    # multicoin.capital, 1kx.capital, fbg.capital,
    # kenetic.capital); .domains — home of ens.domains, a
    # known official domain here; .foundation — home of
    # story.foundation / nil-style project foundations.
    "actor", "airforce", "army", "band", "bike", "boats",
    "careers", "cars", "christmas", "claims", "college",
    "degree", "democrat", "direct", "engineer", "exposed",
}

# Words scammers glue onto a brand to fake a claim page — uniswapclaim,
# ensairdrop, claimuniswap. Used by the brand check below: a brand glued
# to one of these inside a single token is a scam pattern, but a brand
# glued to any other word is not (see the v1.0.3 bug fix).
SCAM_WORDS = {
    "claim", "airdrop", "free", "giveaway", "drop", "bonus", "reward",
    "rewards", "presale", "mint", "win", "gift", "promo", "offer",
    "earn", "get", "sale", "cash", "money", "profit", "double", "2x",
    "x2", "token", "tokens", "crypto", "official", "verify", "wallet",
    "connect", "login", "fund", "funds", "prize", "prizes",
    # Added 2026-12-05 (v1.0.4): the wording airdrop scams use to fake an
    # allocation page — "check your allocation", "snapshot is live",
    # "verify your eligibility". Same glued-brand rule as above.
    "snapshot", "allocation", "eligible", "eligibility", "distribution",
    # Added 2026-12-06 (v1.0.5): the wording airdrop scams now use for
    # a fake "season 2 / phase 2" claim page — "season", "phase",
    # "round" (claim round), "points" (points-to-token conversion),
    # "checker" (eligibility checker). Same glued-brand rule as above.
    "season", "phase", "round", "points", "checker",
    # Added 2026-12-07 (v1.0.6): the wording airdrop scams now use for
    # fake allowlist / task / staking claim pages — "waitlist" and
    # "whitelist" (fake allowlist registration), "quest"/"quests" and
    # "tasks" (complete-tasks-to-claim pages), "lucky" (lucky-draw
    # claims), "staking" (fake staking portals). Same glued-brand
    # rule as above.
    "waitlist", "whitelist", "quest", "quests", "lucky", "staking",
    "tasks",
    # Added 2026-12-08 (v1.0.7): the wording airdrop scams now use
    # for fake spin-wheel / vault / bridge / early-access claim
    # pages — "spin"/"wheel" (spin-the-wheel claims), "vault" (fake
    # vault claims), "bridge" (fake bridge portals), "early"/
    # "access" (fake early-access registration), "register" (fake
    # registration pages), "support" (fake-support pages, e.g.
    # metamasksupport.com). Same glued-brand rule as above.
    # Deliberately NOT added: "swap" — a brand glued to "swap"
    # ("baseswap") is also a real DEX naming pattern, so flagging
    # it would false-positive on legit projects.
    "spin", "wheel", "vault", "bridge", "early", "access",
    "register", "support",
    # Added 2026-12-09 (v1.0.8): the wording airdrop scams now use
    # for fake lottery / winner / migration / upgrade claim pages —
    # "sweepstakes"/"raffle"/"lottery"/"jackpot" (fake lottery draws),
    # "winner"/"winners"/"selected" (fake "you were selected" pages),
    # "exclusive"/"limited"/"urgent" (fake urgency-gated claims),
    # "migrate"/"migration"/"upgrade" (fake token-migration and
    # wallet-upgrade pages). Same glued-brand rule as above.
    "sweepstakes", "raffle", "lottery", "jackpot", "winner",
    "winners", "selected", "exclusive", "limited", "urgent",
    "migrate", "migration", "upgrade",
    # Added 2026-12-09 (v1.0.9): the wording airdrop/wallet scams
    # now use for fake wallet-verification, seed-phrase-phishing
    # and fake-governance claim pages — "kyc"/"verification"/
    # "secure"/"update" (fake wallet-verification pages),
    # "restore"/"recover"/"recovery"/"backup"/"sync"/"import"/
    # "seed"/"phrase" (fake seed-phrase restore/sync pages),
    # "unlock"/"activate"/"confirm"/"approve" (fake wallet-unlock
    # pages), "gas" (fake gas-fee claims), "refund"/
    # "compensation"/"insurance" (fake refund/compensation claims),
    # "vote"/"governance"/"delegate" (fake governance-vote pages),
    # "stake" (fake staking pages — the "staking" word from v1.0.6
    # covers the -ing form, this covers the bare verb).
    # Deliberately NOT added: "key"/"password"/"private" — too
    # generic as glued remainders (a brand glued to "key" is as
    # likely a real product name as a scam page).
    "kyc", "verification", "secure", "update", "restore",
    "recover", "recovery", "sync", "import", "backup", "seed",
    "phrase", "unlock", "activate", "confirm", "approve", "gas",
    "refund", "compensation", "insurance", "vote", "governance",
    "delegate", "stake",
    # Added 2026-12-10 (v1.1.0): the wording airdrop/wallet scams
    # now use for fake verification, sign-in and payout claim pages
    # — "validate"/"validation"/"authenticate"/"auth" (fake
    # wallet-validation pages), "sign"/"signature" (fake sign-a-
    # message pages), "bind"/"linking" (fake bind-your-wallet
    # pages), "check"/"checking" (fake eligibility-check pages),
    # "claiming" (fake claiming pages), "airdrops"/"giveaways"/
    # "drops" (plural/short forms of the v1.0.0 words), "faucet"
    # (fake faucet claims), "testnet"/"mainnet" (fake testnet/
    # mainnet-migration claims), "withdraw"/"withdrawal"/"payout"
    # (fake withdraw-your-airdrop pages). Same glued-brand rule as
    # above. Deliberately NOT added: "swap" (still a real DEX
    # naming pattern — see v1.0.7 note), "key"/"password"/"private"
    # (still too generic — see v1.0.9 note).
    "validate", "validation", "authenticate", "auth", "sign",
    "signature", "bind", "linking", "check", "checking",
    "claiming", "airdrops", "giveaways", "drops", "faucet",
    "testnet", "mainnet", "withdraw", "withdrawal", "payout",
    # Added 2026-12-11 (v1.1.1): the wording airdrop/wallet scams
    # now use for fake unclaimed-allocation, vesting, redeem and
    # instant-payout claim pages — "unclaimed"/"claimable" (fake
    # unclaimed-allocation pages), "vesting"/"unlocking"/"release"
    # (fake vesting/unlock claims), "harvest"/"redeem"/
    # "redemption"/"collect"/"receive" (fake harvest-your-rewards
    # pages), "grab"/"instant" (fake instant-grab claims),
    # "guaranteed"/"fortune"/"treasure"/"riches" (fake guaranteed-
    # payout pages), "challenge"/"contest"/"draw"/"bounty" (fake
    # challenge/contest/draw claims). Same glued-brand rule as
    # above. Deliberately NOT added: "buy" — too generic as a
    # glued remainder (a brand glued to "buy" is as likely a real
    # shop name as a scam page); "swap" (still a real DEX naming
    # pattern — see v1.0.7 note).
    "unclaimed", "claimable", "vesting", "unlocking", "release",
    "harvest", "redeem", "redemption", "collect", "receive",
    "grab", "instant", "guaranteed", "fortune", "treasure",
    "challenge", "contest", "draw", "riches", "bounty",
    # Added 2026-12-12 (v1.1.2): the wording airdrop/wallet scams
    # now use for fake seed-phrase, permit-signing, token-launch
    # and fake-support claim pages — "mnemonic"/"passphrase"/
    # "keystore"/"seedphrase" (fake seed-phrase restore pages,
    # the glued forms of the v1.0.9 "seed"/"phrase" words),
    # "permit"/"allowance"/"revoke"/"signing" (fake permit and
    # allowance-revoke signing pages), "tge"/"ido"/"launchpad"/
    # "listing"/"launch" (fake token-generation-event and
    # launchpad claim pages), "campaign"/"missions" (fake
    # campaign/mission claim pages), "portal"/"helpdesk"/
    # "hotline" (fake support-portal pages), "download"/
    # "extension" (fake wallet download/extension pages). Same
    # glued-brand rule as above. Deliberately NOT added: "buy"
    # (still too generic — see v1.1.1 note); "swap" (still a
    # real DEX naming pattern — see v1.0.7 note).
    "mnemonic", "passphrase", "keystore", "seedphrase",
    "permit", "allowance", "revoke", "signing", "tge", "ido",
    "launchpad", "listing", "launch", "campaign", "missions",
    "portal", "helpdesk", "hotline", "download", "extension",
    # Added 2026-12-13 (v1.1.3): the wording airdrop/wallet
    # scams now use for fake allowlist, cashback, compound-claim
    # and gambling claim pages — "allowlist" (fake allowlist
    # registration, the modern spelling of the v1.0.6
    # "whitelist"), "cashback"/"bonuses"/"offers"/"deals"/
    # "freebies"/"incentives"/"loyalty"/"referral" (fake
    # cashback/bonus/referral claim pages), "winning"/
    # "roulette"/"casino" (fake winning-draw and casino claim
    # pages), "minting"/"freemint"/"nftdrop" (fake mint pages),
    # "fairlaunch"/"earlyaccess"/"claimnow"/"airdropclaim"/
    # "tokenclaim" (the compound forms of the v1.0.0/v1.1.2
    # words — a remainder of "claimnow" contains "claim" with
    # 3 junk characters, so the glued rule's 2-junk cap missed
    # it until the compound itself was listed). Same
    # glued-brand rule as above. Deliberately NOT added: "buy"
    # (still too generic — see v1.1.1 note); "swap" (still a
    # real DEX naming pattern — see v1.0.7 note); "coin" (a
    # brand glued to "coin" is as likely a real project name
    # as a scam page).
    "allowlist", "cashback", "bonuses", "offers", "deals",
    "freebies", "winning", "roulette", "casino", "minting",
    "freemint", "nftdrop", "fairlaunch", "earlyaccess",
    "claimnow", "airdropclaim", "tokenclaim", "incentives",
    "loyalty", "referral",
    # Added 2026-12-14 (v1.1.4): the wording airdrop/wallet
    # scams now use for fake connect-wallet, compound-claim
    # and prize claim pages — "connectwallet"/"verifywallet"
    # (fake connect/verify-your-wallet pages), "claimtokens"/
    # "freetokens"/"bonusclaim"/"rewardclaim"/
    # "airdropreward"/"claimfree"/"freegift"/"tokendrop"/
    # "nftclaim"/"publicmint"/"tokensale" (the compound forms
    # of the v1.0.0 words — a remainder of "bonusclaim"
    # contains "bonus" and "claim" with 5 junk characters
    # each, so the glued rule's 2-junk cap missed it until the
    # compound itself was listed), "voucher"/"instantwin"/
    # "grandprize"/"luckydraw" (fake voucher and prize-draw
    # claims), "signupbonus"/"welcomebonus"/"referralbonus"
    # (fake signup/welcome/referral bonus claims). Same
    # glued-brand rule as above. Deliberately NOT added:
    # "buy" (still too generic — see v1.1.1 note); "swap"
    # (still a real DEX naming pattern — see v1.0.7 note);
    # "coin" (a brand glued to "coin" is as likely a real
    # project name as a scam page — see v1.1.3 note).
    "connectwallet", "verifywallet", "claimtokens",
    "freetokens", "bonusclaim", "rewardclaim",
    "airdropreward", "claimfree", "freegift", "voucher",
    "instantwin", "grandprize", "luckydraw", "tokendrop",
    "nftclaim", "publicmint", "tokensale", "signupbonus",
    "welcomebonus", "referralbonus",
    # Added 2026-12-15 (v1.1.5): the wording airdrop/wallet
    # scams now use for fake free-airdrop, compound-claim,
    # bonus and spin claim pages — "freeairdrop"/
    # "cryptogiveaway"/"tokengiveaway" (fake free-airdrop and
    # giveaway pages), "claimbonus"/"claimreward"/"bonusdrop"/
    # "walletclaim"/"officialclaim"/"officialairdrop" (the
    # compound forms of the v1.0.0 words — a remainder of
    # "claimbonus" contains "claim" and "bonus" with 5 junk
    # characters each, so the glued rule's 2-junk cap missed it
    # until the compound itself was listed), "freecrypto"/
    # "mintnow" (fake free-crypto and mint-now pages),
    # "megabonus"/"superbonus"/"dailybonus"/"weeklybonus"
    # (fake mega/daily bonus claims), "luckyspin"/"freespin"/
    # "casinobonus" (fake spin-wheel and casino bonus claims),
    # "genesisdrop"/"ogclaim" (fake genesis/OG allocation
    # claims). Same glued-brand rule as above. Deliberately
    # NOT added: "buy" (still too generic — see v1.1.1 note);
    # "swap" (still a real DEX naming pattern — see v1.0.7
    # note); "coin" (a brand glued to "coin" is as likely a
    # real project name as a scam page — see v1.1.3 note).
    "freeairdrop", "claimbonus", "claimreward", "freecrypto",
    "cryptogiveaway", "mintnow", "bonusdrop", "tokengiveaway",
    "walletclaim", "officialclaim", "officialairdrop",
    "megabonus", "superbonus", "dailybonus", "weeklybonus",
    "luckyspin", "freespin", "casinobonus", "genesisdrop",
    "ogclaim",
    # Added 2026-12-19 (v1.1.6): the wording airdrop/wallet
    # scams now use for fake compound-bonus, giveaway and
    # multiplier claim pages — "airdropbonus"/"bonusairdrop"/
    # "tokenbonus"/"cryptobonus"/"doublebonus" (fake bonus
    # claims), "claimairdrop"/"giveawayclaim"/"instantclaim"/
    # "megaclaim"/"superclaim" (the compound forms of the
    # v1.0.0 words — a remainder of "claimairdrop" contains
    # "claim" and "airdrop" with 7 and 5 junk characters, so
    # the glued rule's 2-junk cap missed it until the
    # compound itself was listed), "freegiveaway"/
    # "nftgiveaway"/"freenft" (fake giveaway and free-NFT
    # pages), "tokenreward"/"cryptoreward"/"claimprize"
    # (fake reward/prize claims), "x10"/"10x"/"windfall"/
    # "multiplier" (fake multiplier-payout claims). Same
    # glued-brand rule as above. Deliberately NOT added:
    # "buy" (still too generic — see v1.1.1 note); "swap"
    # (still a real DEX naming pattern — see v1.0.7 note);
    # "coin" (a brand glued to "coin" is as likely a real
    # project name as a scam page — see v1.1.3 note).
    "airdropbonus", "claimairdrop", "freegiveaway",
    "giveawayclaim", "bonusairdrop", "tokenbonus",
    "cryptobonus", "nftgiveaway", "freenft", "tokenreward",
    "cryptoreward", "claimprize", "instantclaim",
    "doublebonus", "megaclaim", "superclaim", "x10", "10x",
    "windfall", "multiplier",
    # Added 2026-12-23 (v1.1.7): the wording airdrop/wallet
    # scams now use for fake instant/double-airdrop, cash,
    # points and season claim pages — "instantairdrop"/
    # "doubleairdrop" (fake instant and double airdrops),
    # "megagiveaway"/"supergiveaway"/"giveawaybonus" (fake
    # mega giveaways), "freereward"/"instantreward" (fake
    # reward claims), "claimcash"/"freecash"/"cashbonus"
    # (fake cash claims), "claimpoints"/"pointsbonus"
    # (points-to-token conversion claims), "snapshotclaim"/
    # "allocationclaim" (fake snapshot/allocation claims —
    # the compound forms contain a known scam word with 5+
    # junk characters, so they slipped past the glued rule's
    # 2-junk cap until the compound itself was listed),
    # "presaleclaim"/"mintbonus" (fake presale/mint claims),
    # "stakingclaim"/"questclaim"/"referralclaim"/
    # "welcomeclaim" (fake staking, quest, referral and
    # welcome-bonus claims). Same glued-brand rule as above.
    # Deliberately NOT added: "buy" (still too generic — see
    # v1.1.1 note); "swap" (still a real DEX naming pattern —
    # see v1.0.7 note); "coin" (a brand glued to "coin" is
    # as likely a real project name as a scam page — see
    # v1.1.3 note).
    "instantairdrop", "doubleairdrop", "megagiveaway",
    "supergiveaway", "giveawaybonus", "freereward",
    "instantreward", "claimcash", "freecash", "cashbonus",
    "claimpoints", "pointsbonus", "snapshotclaim",
    "allocationclaim", "presaleclaim", "mintbonus",
    "stakingclaim", "questclaim", "referralclaim",
    "welcomeclaim",
    # Added 2026-12-27 (v1.1.8): the wording airdrop/wallet
    # scams now use for fake season/phase/round, points and
    # singular-token claim pages — "seasonclaim"/"phaseclaim"/
    # "roundclaim" (fake season, phase and round claims),
    # "pointsclaim"/"rewardpoints"/"bonuspoints"/"freepoints"
    # (points-to-token conversion claims, the mirror of
    # "claimpoints"/"pointsbonus"), "airdropseason" (fake
    # airdrop-season pages), "snapshotbonus"/"allocationbonus"
    # (fake snapshot/allocation bonuses), "stakingreward"/
    # "questreward"/"referralreward"/"welcomereward" (fake
    # staking, quest, referral and welcome rewards),
    # "signupclaim" (fake sign-up claims), "walletbonus"
    # (fake wallet bonuses), "freetoken"/"claimtoken" (the
    # singular forms — "freetokens"/"claimtokens" were listed
    # but the singulars contain a known scam word with 5 junk
    # characters, so they slipped past the glued rule's 2-junk
    # cap), "nftbonus"/"nftreward" (fake NFT bonuses and
    # rewards). Same glued-brand rule as above. Deliberately
    # NOT added: "buy" (still too generic — see v1.1.1 note);
    # "swap" (still a real DEX naming pattern — see v1.0.7
    # note); "coin" (a brand glued to "coin" is as likely a
    # real project name as a scam page — see v1.1.3 note).
    "seasonclaim", "phaseclaim", "roundclaim",
    "pointsclaim", "rewardpoints", "bonuspoints",
    "freepoints", "airdropseason", "snapshotbonus",
    "allocationbonus", "stakingreward", "questreward",
    "referralreward", "welcomereward", "signupclaim",
    "walletbonus", "freetoken", "claimtoken", "nftbonus",
    "nftreward",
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
    """Registrable domain, aware of two-label public suffixes.

    Taking just the last two labels is wrong for hosts like
    uniswap.co.uk (registrable domain is uniswap.co.uk, not co.uk) and
    foo.vercel.app (foo.vercel.app, not vercel.app). A curated suffix list
    covers the common cases; anything else falls back to last-two-labels.
    """
    host = host.lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if ".".join(parts[-2:]) in PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# Two-label public suffixes (country-code second levels and hosting
# platforms where users get their own third-level domain). Used by
# registrable_domain() — see above.
PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "or.jp", "ne.jp", "ac.jp",
    "co.kr", "or.kr", "ne.kr",
    "com.br", "net.br", "org.br",
    "co.za", "org.za", "net.za",
    "com.mx", "org.mx", "gob.mx",
    "co.in", "org.in", "net.in",
    "com.sg", "org.sg", "net.sg",
    "com.hk", "org.hk", "net.hk",
    "com.tw", "org.tw", "net.tw",
    "com.tr", "org.tr", "net.tr",
    "com.pl", "org.pl", "net.pl",
    "co.id", "or.id", "web.id",
    "com.ph", "org.ph", "net.ph",
    "com.vn", "org.vn", "net.vn",
    "com.my", "org.my", "net.my",
    "co.il", "org.il", "net.il",
    "com.ar", "org.ar", "net.ar",
    "com.co", "org.co", "net.co",
    "com.pe", "org.pe", "net.pe",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
    "herokuapp.com", "azurewebsites.net", "appspot.com", "cloudfront.net",
    "web.app", "firebaseapp.com", "s3.amazonaws.com", "glitch.me", "repl.co",
}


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


def glued_remainder_is_scam(rem):
    """Is the rest of a token (after removing a brand) a scam word?

    BUG fixed in v1.1.0: the glued-brand check used to require the
    remainder to be EXACTLY a scam word, so one junk character was
    enough to slip past it — uniswapxclaim.evil-example.com scored
    LOW (10) while uniswapclaim.xyz was caught, and a scammer only
    had to insert an "x" or "1" between the brand and the scam word.
    A remainder now also counts when it starts or ends with a scam
    word of 4+ letters with at most 2 junk characters on the other
    side ("xclaim", "claim1", "2xairdrop"). The 4-letter floor keeps
    short words ("2x", "win", "get", "gas") from matching inside
    ordinary words, and the 2-junk cap keeps real words out:
    "learn" ends with "earn" but its leftover ("l") is 1 char, so
    "uniswaplearn" now flags — a brand glued to a learn-to-earn
    word is the pattern, not a real product name — while the pinned
    false positives still pass: "database" (remainder "data"),
    "python" ("on"), "consensus" ("cons"/"us"), "lenscrafters"
    ("crafters"), "scrolling" ("ing"), "blurt" ("t") and
    "baseswap" ("swap", deliberately not a scam word) are untouched.
    The call site only passes remainders whose brand-adjacent
    character is alphanumeric: a hyphen between brand and remainder
    ("bluesky-claim") means separate words, not glue.
    BUG fixed in v1.1.1: the v1.1.0 rule only allowed junk on ONE
    side of the scam word, so junk on BOTH sides slipped through —
    uniswapxclaim1.xyz scored 25 (no brand flag) while
    uniswapxclaim.xyz and uniswapclaim1.xyz were both caught at 45,
    and a scammer only had to wrap the scam word in one junk
    character on each side. A scam word now also counts when it sits
    inside the remainder with at most 2 junk characters in TOTAL
    ("xclaim1", "1airdrop2"), which subsumes the one-sided rule.
    The 2-junk cap still holds: "airdropper" (3 junk) stays clean.
    """
    if rem in SCAM_WORDS:
        return True
    for w in SCAM_WORDS:
        if len(w) < 4:
            continue
        if w in rem and len(rem) - len(w) <= 2:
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


# TLDs served by CentralNic's RDAP (https://rdap.centralnic.com/<tld>/...).
# Many of these are also in SUSPICIOUS_TLDS — the TLDs scammers use most.
CENTRALNIC_TLDS = {
    "xyz", "top", "club", "site", "online", "fun", "icu", "cyou", "buzz",
    "live", "store", "space", "website", "tech", "press", "host", "bar",
    "rest", "bid", "win", "loan", "men", "kim", "party", "trade", "review",
    "date", "faith", "cricket", "accountant", "science", "stream", "racing",
    "mom", "lat", "work", "sbs", "quest", "cam", "monster", "ink", "wiki",
    "pro", "art", "fan", "love",
}


def domain_age_days(host):
    """Registration age via RDAP.

    Returns (age_in_days, not_registered). Age is None when it could not be
    determined; not_registered is True only when a registry RDAP server
    answered 404 (authoritative "no such domain").

    Chain: IANA bootstrap (rdap.org) first, then the registry directly —
    Verisign for .com/.net and CentralNic for its TLDs. The old code queried
    https://rdap.verisign.com/net/v1/ for EVERY TLD; Verisign answers that
    path with an empty reply for .com domains, so the fallback never worked.
    Known remaining limitation: .org RDAP (Public Interest Registry) returns
    403 "request blocked" from some networks/VMs, so .org ages often stay
    unknown. Raw WHOIS (port 43) is not a fallback here — sandboxed
    environments typically block non-HTTP TCP.
    """
    reg = registrable_domain(host)
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    urls = [f"https://rdap.org/domain/{reg}"]
    if tld in ("com", "net"):
        urls.append(f"https://rdap.verisign.com/{tld}/v1/domain/{reg}")
    if tld in CENTRALNIC_TLDS:
        urls.append(f"https://rdap.centralnic.com/{tld}/domain/{reg}")
    not_registered = False
    for url in urls:
        try:
            r = requests.get(url, headers={**UA, "Accept": "application/rdap+json"},
                             timeout=8, allow_redirects=True)
            if r.status_code == 404:
                # 404 from the registry itself (after any rdap.org redirect)
                # means the domain is not registered. A 404 straight from
                # rdap.org means the TLD has no RDAP service — no conclusion.
                if "rdap.org" not in r.url:
                    not_registered = True
                continue
            if r.status_code != 200:
                continue
            data = r.json()
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    return (datetime.now(timezone.utc) - dt).days, False
        except Exception:
            continue
    return None, not_registered


# ---------------------------------------------------------------------------
# URL mode
# ---------------------------------------------------------------------------
def check_url(raw_url):
    # BUG fixed in v1.0.8: browsers treat "\" as "/" in http(s) URLs
    # (WHATWG URL spec) and strip ASCII tab / LF / CR from the URL
    # before parsing, but urlparse() does neither — so
    # https://evil.com\@uniswap.org/ parsed with hostname
    # "uniswap.org" and scored TRUSTED (0), while a browser actually
    # visits evil.com. Normalize the same way a browser would before
    # parsing, so the host checked is the host a browser would visit.
    # (The reverse direction, https://uniswap.org\@evil.com/, really
    # does go to uniswap.org — the backslash becomes a path separator
    # after the host — so it stays trusted, as the test pins.)
    url = "".join(c for c in raw_url.strip() if c not in "\t\r\n")
    url = url.replace("\\", "/")
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    # BUG fixed in v1.1.3 (percent-encoded host): browsers
    # percent-decode the host before IDNA processing (WHATWG URL
    # spec), so https://uniswap%2eorg.evil-example.com/ and
    # https://%75niswap.evil-example.com/ really visit
    # uniswap.org.evil-example.com / uniswap.evil-example.com,
    # but urlparse() left the "%2e"/"%75" in the hostname, no
    # label matched the brand, and both scored LOW (10, only
    # the mocked-unreachable points). Decode the host the same
    # way a browser would before checking it — the reverse
    # direction (https://%75niswap.org/) really is uniswap.org,
    # so it stays trusted, as the test pins.
    host = unquote(parsed.hostname or "").lower()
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

    # --- brand impersonation in the URL userinfo ---------------------------
    # BUG fixed in v1.1.2: everything before the "@" in a URL is
    # userinfo, not the host — a browser visiting
    # https://uniswap.org@evil-example.com/claim goes to
    # evil-example.com, but the link *reads* as uniswap.org. The
    # brand check below only scanned the host, so that URL scored
    # LOW (10, only the mocked-unreachable points; a resolving
    # old domain scored 0) while uniswap-claim-free.xyz was
    # caught. Userinfo that names a known official domain or
    # brand is now flagged as impersonation. Plain userinfo with
    # no brand in it (user:pass@host) is not flagged, and
    # userinfo on the official domain itself
    # (https://example.com@uniswap.org/) stays trusted — the
    # early return above already handled it, and the browser
    # really does go to uniswap.org there.
    username = unquote(parsed.username or "").lower()
    if username:
        for known, name in KNOWN_OFFICIAL.items():
            brands = {b for b in
                      (known.split(".")[0],
                       name.lower().replace(" ", "").replace(".", ""))
                      if len(b) >= 2}
            if known in username or username in brands:
                flag(35, f"URL puts '{username}' before the '@' — that "
                         f"is userinfo, not the site; a browser "
                         f"actually visits {host}, not {name} ({known}).")
                break

    # --- structural red flags ----------------------------------------------
    if parsed.scheme == "http":
        flag(10, "Uses plain HTTP, not HTTPS.")
    if is_ip(host):
        flag(30, "The link points to a raw IP address instead of a domain name.")
    if "xn--" in host or any(ord(c) > 127 for c in host):
        # BUG fixed in v1.0.5: the confusables check used to be an
        # `elif` after this branch, so it could never fire — every
        # Cyrillic/Greek lookalike is non-ASCII and took this branch
        # first, and the specific homograph message was dead code. The
        # check runs inside the branch now: a Cyrillic/Greek lookalike
        # gets the specific message, other non-ASCII or punycode hosts
        # get the generic one. Same +40 either way.
        if has_confusables(host):
            flag(40, "Contains Cyrillic/Greek lookalike letters (homograph attack).")
        else:
            flag(40, "Internationalized domain (punycode / non-ASCII) — classic homograph trick.")
    if host in URL_SHORTENERS or reg in URL_SHORTENERS:
        flag(15, "URL shortener — the real destination is hidden.")
    if tld in SUSPICIOUS_TLDS:
        flag(15, f".{tld} is a TLD abused in phishing far more often than average.")

    # --- typosquat vs known official domains --------------------------------
    # BUG fixed in v1.0.9: a registrable domain listed in
    # BRAND_COLLISIONS is a real site owned by a different, established
    # company — it is not a lookalike just because it sits 1-2 edits
    # from a short official domain (sky.com is 2 edits from okx.com,
    # ink.com 2 from ankr.com, sui.com 2 from sui.io), so the
    # typo-squat flag is skipped for those domains. The brand check
    # below skips their colliding brand word the same way.
    best, best_dist = None, 99
    for known in KNOWN_OFFICIAL:
        d = levenshtein(reg, known)
        if d < best_dist:
            best, best_dist = known, d
    if reg not in BRAND_COLLISIONS:
        if best_dist == 1:
            flag(35, f"One character away from the official {KNOWN_OFFICIAL[best]} domain ({best}) — likely a typo-squat.")
        elif best_dist == 2:
            flag(20, f"Very close to the official {KNOWN_OFFICIAL[best]} domain ({best}) — possible typo-squat.")
        elif best_dist == 0:
            pass  # handled above (exact match)

    # --- brand name inside a different domain ---------------------------------
    # e.g. uniswap-claim-free.xyz: the brand is real, the domain is not.
    # Also catches the brand as a subdomain label, e.g. uniswap.org.evil.com.
    # A brand already flagged as a typo-squat (1-2 chars away) is skipped
    # here — counting the same lookalike twice inflated the score.
    #
    # BUG fixed in v1.0.2: the brand used to be only the domain's first
    # label (known.split(".")[0]), and brands shorter than 4 chars were
    # skipped outright. That left two projects with NO brand protection at
    # all: Jupiter (site jup.ag — the brand is "jupiter", not "jup") and ENS
    # (site ens.domains — "ens" is 3 chars, so it was skipped). Phishing
    # domains like jupiter-claim.ag and ens-airdrop.com scored LOW (10) and
    # slipped through. The check now also uses the project name, and short
    # brands are matched only as a whole token/label — substring-matching
    # "ens" would false-positive on words like "consensus".
    for known, name in KNOWN_OFFICIAL.items():
        if reg == known:
            continue
        if levenshtein(reg, known) <= 2:
            continue  # already flagged as a typo-squat of this brand
        # One-character labels are not brands: z.cash would otherwise
        # add "z", and any domain with a lone "z" token (e.g. z.com)
        # would be flagged as Zcash abuse. Two characters ("0x") is
        # the shortest real brand label in the list.
        brands = {b for b in
                  (known.split(".")[0],
                   name.lower().replace(" ", "").replace(".", ""))
                  if len(b) >= 2}
        reg_tokens = set(re.split(r"[^a-z0-9]+", reg))
        host_labels = set(host.split("."))
        flagged = False
        for brand in brands:
            if not brand:
                continue
            # BUG fixed in v1.0.9 (see BRAND_COLLISIONS): this brand
            # word belongs to a different, established company on
            # this registrable domain (e.g. "sky" on sky.com, the
            # broadcaster — not Sky Money), so it is not brand abuse
            # here. Other brands on the same domain are still checked.
            if brand in BRAND_COLLISIONS.get(reg, set()):
                continue
            if brand in reg_tokens:
                flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                         f"the real site is {known}.")
                flagged = True
                break
            # Brand glued to a scam word inside one token, e.g.
            # uniswapclaim / claimuniswap / ensairdrop.
            #
            # (v1.0.3: the old check matched the brand as a raw
            # substring of the domain, so legit sites false-positived
            # — python.org (Pyth), database.com (Base),
            # lenscrafters.com (Lens), scrolling.com (Scroll),
            # blurt.blog (Blur) — while ensairdrop.com scored LOW
            # because short brands only matched as whole tokens. A
            # glued brand now counts only when the rest of the token
            # is a scam word, so "uniswapclaim" flags but "database"
            # (remainder "data") does not.)
            #
            # BUG fixed in v1.0.7: the glued check only ran over
            # tokens of the registrable domain, never over subdomain
            # labels — so uniswapclaim.evil.com scored LOW (10) while
            # the same glue on uniswapclaim.xyz was caught, and a
            # scammer only had to move the glue into a subdomain to
            # slip through. The check now runs over the registrable
            # domain tokens AND the subdomain labels (the union is a
            # superset, so registrable-domain behaviour is unchanged).
            # The scam-word guard still protects ordinary words:
            # uniswapdocs.example.com (remainder "docs") is not
            # flagged, only a remainder that is itself a scam word.
            for token in reg_tokens | host_labels:
                if brand in token and token != brand:
                    i = token.find(brand)
                    pre, suf = token[:i], token[i + len(brand):]
                    # A separator between the brand and the rest
                    # means the two are separate words, not glue:
                    # "bluesky-claim" is Bluesky + claim, not Sky
                    # brand abuse — the junk-separator rule below
                    # only fires when the brand touches the remainder
                    # directly (the remainder's brand-adjacent
                    # character is alphanumeric). Hyphen-separated
                    # brands are still caught by the whole-token
                    # check above (reg_tokens splits on "-").
                    pre_glued = bool(pre) and pre[-1].isalnum() and \
                        glued_remainder_is_scam(pre)
                    suf_glued = bool(suf) and suf[0].isalnum() and \
                        glued_remainder_is_scam(suf)
                    if pre_glued or suf_glued:
                        flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                                 f"the real site is {known}.")
                        flagged = True
                        break
            if flagged:
                break
            # BUG fixed in v1.1.4: a brand with only digits glued
            # to it slipped through — uniswap1.com,
            # uniswap123.com, 1uniswap.com, metamask2.com,
            # binance123.com, ens1.com and
            # uniswap1.evil-example.com all scored LOW (10),
            # while uniswapclaim.xyz (glued scam word) and
            # uniswap.org.evil-example.com (whole subdomain
            # label) were both caught. The glued check requires
            # the remainder to be a scam word, and a pure digit
            # remainder ("1", "123") is not one; the typo-squat
            # check misses it too, because the digit plus a
            # different TLD puts the domain more than 2 edits
            # from the official one (uniswap1.com vs
            # uniswap.org). A token that is exactly the brand
            # plus digits, or digits plus the brand, now flags
            # — including hyphen-separated in a subdomain label
            # (uniswap-1.evil-example.com,
            # 1-uniswap.evil-example.com), which the v1.1.3
            # token check missed because "1" is not a scam
            # word. The digit-only requirement is what keeps
            # ordinary words clean: python.org (brand "pyth" +
            # "on"), blurt.blog ("blur" + "t"), database.com
            # ("base" + "data"), scrolling.com ("scroll" +
            # "ing") and baseswap.xyz ("base" + "swap") all
            # have letter remainders, so they still get no
            # brand points, as the test pins. Brands shorter
            # than 3 characters are excluded ("0x" + digits is
            # as likely a hex-flavoured dev name as a
            # lookalike), official domains return trusted
            # above (21shares.com), and BRAND_COLLISIONS domains
            # are exempted by the check at the top of this loop
            # (b3.com stays LOW/caution).
            if len(brand) >= 3:
                for token in reg_tokens | host_labels:
                    if re.fullmatch(
                            rf"{re.escape(brand)}\d+|\d+{re.escape(brand)}",
                            token):
                        flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                                 f"the real site is {known}.")
                        flagged = True
                        break
                if not flagged:
                    for label in host.split("."):
                        tokens = [t for t in
                                  re.split(r"[^a-z0-9]+", label) if t]
                        if len(tokens) == 2 and (
                                (tokens[0] == brand
                                 and tokens[1].isdigit())
                                or (tokens[1] == brand
                                    and tokens[0].isdigit())):
                            flag(20, f"Uses the {name} brand name in a subdomain of a different domain "
                                     f"({host}) — the real site is {known}. Check this is an official "
                                     f"mirror/docs host, not a lookalike.")
                            flagged = True
                            break
            if flagged:
                break
            # BUG fixed in v1.1.6: a brand written in leetspeak
            # (digit-for-letter substitutions) on a different
            # TLD slipped through — un1swap.com, m3tamask.com,
            # un1swapclaim.com, uniswapcl41m.com, un1-swap.com
            # and un1swap.evil-example.com all scored LOW (10,
            # only the mocked-unreachable points), while
            # uniswapclaim.xyz (glued) and uniswap1.com (digit
            # glue, v1.1.4) were both caught. No token equals
            # the brand, the glued check needs the brand intact
            # inside one token, and the substitution plus a
            # different TLD puts the domain more than 2 edits
            # from the official one (un1swap.com vs
            # uniswap.org), so the typo-squat check misses it
            # too — on the official TLD it is 1 edit and already
            # caught (c0inbase.com, bin4nce.com stay MEDIUM 45
            # via the typo-squat flag, not double-counted
            # here). A token that decodes back into exactly
            # the brand, or the brand glued to a scam word
            # (either side may be leeted: "un1swapclaim",
            # "uniswapcl41m"), now flags +20 — including
            # hyphen-split labels whose tokens join into the
            # leeted brand ("un1-swap"). The substitution map
            # is the standard one (0=o, 1=i/l, 3=e, 4=a, 5=s,
            # 7=t, 8=b; "1" is ambiguous, so both readings are
            # tried, capped at 4 ones per token so the variant
            # set stays small). The exact-decode requirement is
            # what keeps ordinary digit names clean: python.org
            # (brand "pyth" + "on"), database.com, lenscrafters
            # .com, scrolling.com, blurt.blog and baseswap.xyz
            # contain no digit at all, and a digit token that
            # does not decode into a brand (web3, b3) gets no
            # brand points, as the test pins. Brands shorter than
            # 4 characters or containing digits themselves
            # ("ens", "sui", "0x", "1inch") are excluded —
            # decoding a 3-letter brand is as likely an
            # ordinary abbreviation as a lookalike — official
            # domains return trusted above, and
            # BRAND_COLLISIONS domains are exempted by the
            # check at the top of this loop.
            # best_dist > 2: a leet domain on the official TLD
            # is already typo-flagged above (c0inbase.com,
            # bin4nce.com), and the same lookalike must not be
            # counted twice via a second official domain with
            # the same brand (binance.us, solana.fm).
            if len(brand) >= 4 and brand.isalpha() and best_dist > 2:
                leet_map = {"0": "o", "3": "e", "4": "a",
                            "5": "s", "7": "t", "8": "b"}

                def leet_variants(token):
                    variants = {""}
                    for ch in token:
                        if ch == "1":
                            opts = ("i", "l")
                        elif ch in leet_map:
                            opts = (leet_map[ch],)
                        else:
                            opts = (ch,)
                        variants = {v + o for v in variants
                                    for o in opts}
                    return variants

                leet_candidates = set(reg_tokens | host_labels)
                for label in host.split("."):
                    tokens = [t for t in
                              re.split(r"[^a-z0-9]+", label) if t]
                    if len(tokens) >= 2:
                        leet_candidates.add("".join(tokens))
                for token in leet_candidates:
                    if (not any(c.isdigit() for c in token)
                            or token.count("1") > 4):
                        continue
                    for norm in leet_variants(token):
                        if (norm == brand
                                or (norm.startswith(brand)
                                    and glued_remainder_is_scam(
                                        norm[len(brand):]))
                                or (norm.endswith(brand)
                                    and glued_remainder_is_scam(
                                        norm[:-len(brand)]))):
                            flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                                     f"the real site is {known}.")
                            flagged = True
                            break
                    if flagged:
                        break
            if flagged:
                break
            # BUG fixed in v1.1.7: a brand with one letter
            # doubled (the classic typo-squat spelling) on a
            # different TLD slipped through — unniswap.com,
            # uniswaap.com, metaamask.com, unniswapclaim.com,
            # claimunniswap.xyz, unni-swap.com and
            # unniswap.evil-example.com all scored LOW (10,
            # only the mocked-unreachable points; the .xyz
            # one got no brand points at all), while
            # uniswapclaim.com (glued) and un1swap.com
            # (leetspeak, v1.1.6) were both caught. No token
            # equals the brand, the glued check needs the
            # brand intact inside one token, and the extra
            # letter plus a different TLD puts the domain
            # more than 2 edits from the official one, so the
            # typo-squat check misses it too. A token that
            # collapses back into exactly the brand by
            # deleting one of a pair of identical adjacent
            # letters, or into the brand glued to a scam word
            # ("unniswapclaim", "claimunniswap"), now flags
            # +20 — including hyphen-split labels whose tokens
            # join into the doubled brand ("unni-swap"). The
            # doubled-letter requirement is what keeps
            # ordinary words clean: python.org (brand "pyth" +
            # "on"), database.com, lenscrafters.com,
            # scrolling.com (deleting one "l" gives
            # "scroling", not "scroll"), blurt.blog ("blur" +
            # "t", no doubled letter) and baseswap.xyz contain
            # no token that collapses into a brand, as the
            # test pins. Brands shorter than 4 characters or
            # containing digits themselves ("ens", "sui",
            # "0x", "1inch") are excluded — doubling a
            # 3-letter brand is as likely an ordinary
            # abbreviation as a lookalike — official domains
            # return trusted above, and BRAND_COLLISIONS
            # domains are exempted by the check at the top of
            # this loop. best_dist > 2: a doubled domain on
            # the official TLD is already typo-flagged above
            # (unniswap.org, binannce.com), and the same
            # lookalike must not be counted twice via a
            # second official domain with the same brand
            # (binance.us, solana.fm).
            if len(brand) >= 4 and brand.isalpha() and best_dist > 2:
                doubled_candidates = set(reg_tokens | host_labels)
                for label in host.split("."):
                    tokens = [t for t in
                              re.split(r"[^a-z0-9]+", label) if t]
                    if len(tokens) >= 2:
                        doubled_candidates.add("".join(tokens))
                for token in doubled_candidates:
                    for i in range(len(token) - 1):
                        if not (token[i] == token[i + 1]
                                and token[i].isalpha()):
                            continue
                        norm = token[:i] + token[i + 1:]
                        # The doubled letter must sit inside
                        # the brand itself, or collapsing it
                        # must leave a remainder that is
                        # EXACTLY a scam word
                        # ("uniswapclaaim" -> "uniswapclaim").
                        # Collapsing a doubled letter elsewhere
                        # in the remainder would quietly shrink
                        # the glued rule's 2-junk cap:
                        # "uniswapairdropper" collapses to
                        # "uniswapairdroper", whose remainder
                        # "airdroper" is "airdrop" + 2 junk —
                        # but the pinned v1.1.1 rule says
                        # "airdropper" (3 junk) stays clean, so
                        # it must not flag here either.
                        if norm == brand:
                            hit = True
                        elif norm.startswith(brand):
                            rem = norm[len(brand):]
                            hit = rem in SCAM_WORDS or (
                                i < len(brand)
                                and glued_remainder_is_scam(rem))
                        elif norm.endswith(brand):
                            rem = norm[:-len(brand)]
                            hit = rem in SCAM_WORDS or (
                                i >= len(token) - len(brand) - 1
                                and glued_remainder_is_scam(rem))
                        else:
                            hit = False
                        if hit:
                            flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                                     f"the real site is {known}.")
                            flagged = True
                            break
                    if flagged:
                        break
            if flagged:
                break
            # BUG fixed in v1.1.8: a brand with two adjacent
            # letters transposed (the other classic typo-squat
            # spelling) on a different TLD slipped through —
            # unsiwap.com, unisawp.com, meatmask.com,
            # unsiwapclaim.com, unsi-wap.com and
            # unsiwap.evil-example.com all scored LOW (10, only
            # the mocked-unreachable points), and
            # claimunsiwap.xyz got no brand points at all, while
            # uniswapclaim.com (glued), un1swap.com (leetspeak,
            # v1.1.6) and unniswap.com (doubled letter, v1.1.7)
            # were all caught. No token equals the brand, the
            # glued check needs the brand intact inside one
            # token, and the transposition (2 edits under plain
            # Levenshtein) plus a different TLD puts the domain
            # more than 2 edits from the official one, so the
            # typo-squat check misses it too. A token that
            # becomes exactly the brand by swapping one pair of
            # adjacent letters, or the brand glued to a scam
            # word ("unsiwapclaim", "claimunsiwap",
            # "uniswapcliam"), now flags +20 — including
            # hyphen-split labels whose tokens join into the
            # transposed brand ("unsi-wap"). The transposition
            # must sit inside the brand itself, or swapping it
            # must leave a remainder that is EXACTLY a scam word
            # ("uniswapcliam" -> "uniswapclaim"): transposing
            # letters elsewhere in the remainder would quietly
            # shrink the glued rule's 2-junk cap, the same
            # guard as the doubled-letter check above. The
            # exact-swap requirement is what keeps ordinary
            # words clean: python.org, database.com,
            # lenscrafters.com, scrolling.com, blurt.blog,
            # baseswap.xyz and web3.com contain no token that
            # swaps into a brand, as the test pins. Brands
            # shorter than 4 characters or containing digits
            # themselves ("ens", "sui", "0x", "1inch") are
            # excluded — transposing a 3-letter brand is as
            # likely an ordinary abbreviation as a lookalike —
            # official domains return trusted above, and
            # BRAND_COLLISIONS domains are exempted by the
            # check at the top of this loop. best_dist > 2: a
            # transposed domain on the official TLD is already
            # typo-flagged above (unsiwap.org is 2 edits from
            # uniswap.org, binanec.com 2 from binance.com), and
            # the same lookalike must not be counted twice via
            # a second official domain with the same brand
            # (binance.us, solana.fm).
            if len(brand) >= 4 and brand.isalpha() and best_dist > 2:
                transposed_candidates = set(reg_tokens | host_labels)
                for label in host.split("."):
                    tokens = [t for t in
                              re.split(r"[^a-z0-9]+", label) if t]
                    if len(tokens) >= 2:
                        transposed_candidates.add("".join(tokens))
                for token in transposed_candidates:
                    for i in range(len(token) - 1):
                        if not (token[i] != token[i + 1]
                                and token[i].isalpha()
                                and token[i + 1].isalpha()):
                            continue
                        norm = (token[:i] + token[i + 1]
                                + token[i] + token[i + 2:])
                        if norm == brand:
                            hit = True
                        elif norm.startswith(brand):
                            rem = norm[len(brand):]
                            hit = rem in SCAM_WORDS or (
                                i + 1 < len(brand)
                                and glued_remainder_is_scam(rem))
                        elif norm.endswith(brand):
                            rem = norm[:-len(brand)]
                            hit = rem in SCAM_WORDS or (
                                i >= len(token) - len(brand)
                                and glued_remainder_is_scam(rem))
                        else:
                            hit = False
                        if hit:
                            flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                                     f"the real site is {known}.")
                            flagged = True
                            break
                    if flagged:
                        break
            if flagged:
                break
            # BUG fixed in v1.1.3: a brand hyphen/underscore-glued
            # to a scam word inside a SUBDOMAIN label slipped
            # through — uniswap-claim.evil-example.com,
            # claim-uniswap.evil-example.com and
            # metamask-airdrop.evil-example.com all scored LOW
            # (10), while uniswapclaim.evil-example.com (glued,
            # v1.0.7) and uniswap-claim.xyz (registrable-domain
            # tokens) were both caught. The whole-token check
            # only split the registrable domain, the glued check
            # requires the brand to touch the remainder directly
            # (a "-" means separate words), and the subdomain
            # check below only matched a whole label. A subdomain
            # label whose tokens contain the brand AND a scam
            # word ("uniswap"+"claim", "claim"+"uniswap") now
            # flags. The scam-word requirement is what keeps
            # ordinary hyphenated labels clean:
            # knowledge-base.example.com (brand "base" next to
            # "knowledge", not a scam word), uniswap-docs.
            # evil-example.com ("docs") and bluesky-claim.
            # example.com ("sky" is not a token of "bluesky")
            # still get no brand points, as the test pins.
            for label in host.split("."):
                tokens = [t for t in re.split(r"[^a-z0-9]+", label) if t]
                if brand in tokens and any(
                        t in SCAM_WORDS for t in tokens if t != brand):
                    flag(20, f"Uses the {name} brand name in a subdomain of a different domain "
                             f"({host}) — the real site is {known}. Check this is an official "
                             f"mirror/docs host, not a lookalike.")
                    flagged = True
                    break
            if flagged:
                break
            # BUG fixed in v1.1.5: a brand split by a hyphen (or
            # split across two subdomain labels) slipped through
            # — uni-swap.com, meta-mask.com and u-n-i-s-w-a-p.com
            # all scored LOW (10, only the mocked-unreachable
            # points), uni-swap-claim.xyz and meta-mask-claim.xyz
            # got no brand points at all (only the .xyz TLD
            # points), and uni.swap.evil-example.com /
            # uniswap-org.evil-example.com /
            # metamask-io.evil-example.com scored LOW too, while
            # uniswapclaim.xyz (glued) and uniswap-claim.xyz
            # (whole token) were both caught. Splitting the brand
            # means no token equals it, the glued check needs the
            # brand intact inside one token, and the hyphen plus
            # a different TLD puts the domain more than 2 edits
            # from the official one, so the typo-squat check
            # misses it as well. A label whose hyphen/underscore
            # tokens join back into exactly the brand
            # ("uni"+"swap", "u"+"n"+"i"+"s"+"w"+"a"+"p"), the
            # brand plus a scam word / digits / the official TLD
            # ("uni-swap-claim", "uniswap-org" faking
            # uniswap.org), or two adjacent labels that join into
            # the brand ("uni.swap.evil-example.com") now flags.
            # The joined-remainder requirement is what keeps
            # ordinary hyphenated labels clean:
            # knowledge-base.example.com (joined "knowledgebase",
            # remainder "knowledge" is not a scam word),
            # bluesky-claim.example.com (joined "blueskyclaim"
            # neither starts nor ends with "sky") and
            # uniswap-docs.evil-example.com (remainder "docs")
            # still get no brand points, as the test pins.
            # Brands shorter than 4 characters are excluded
            # (splitting "ens"/"sui"/"sky" into pieces is as
            # likely an ordinary abbreviation as a lookalike),
            # official domains return trusted above, and
            # BRAND_COLLISIONS domains are exempted by the check
            # at the top of this loop.
            if len(brand) >= 4:
                split_hit = False
                labels = host.split(".")
                for label in labels:
                    tokens = [t for t in
                              re.split(r"[^a-z0-9]+", label) if t]
                    if len(tokens) < 2:
                        continue
                    joined = "".join(tokens)
                    if joined == brand:
                        split_hit = True
                        break
                    remainders = []
                    if joined.startswith(brand):
                        remainders.append(joined[len(brand):])
                    if joined.endswith(brand):
                        remainders.append(joined[:-len(brand)])
                    official_tld = known.rsplit(".", 1)[-1]
                    if any(rem and (rem.isdigit()
                                    or rem == official_tld
                                    or glued_remainder_is_scam(rem))
                           for rem in remainders):
                        split_hit = True
                        break
                if not split_hit:
                    for first, second in zip(labels, labels[1:]):
                        if (first.isalpha() and second.isalpha()
                                and first + second == brand):
                            split_hit = True
                            break
                if split_hit:
                    flag(20, f"Uses the {name} brand name inside a different domain ({reg}) — "
                             f"the real site is {known}.")
                    flagged = True
                    break
            if brand in host_labels:
                flag(20, f"Uses the {name} brand name in a subdomain of a different domain "
                         f"({host}) — the real site is {known}. Check this is an official "
                         f"mirror/docs host, not a lookalike.")
                flagged = True
                break
        if flagged:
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
            final_reg = registrable_domain(final_host)
            if host in URL_SHORTENERS or reg in URL_SHORTENERS:
                # Redirecting elsewhere is what a shortener is for — the
                # shortener itself is already flagged (+15) above. Scoring
                # the redirect too double-counts the same fact.
                notes.append(f"Short link resolves to {final_host}.")
            elif final_reg == reg:
                # BUG fixed in v1.0.6: the old code compared the full
                # hosts, so a normal www/app redirect (example.com ->
                # www.example.com) scored +20 "Redirects to a different
                # domain" even though it never leaves the domain. Only a
                # hop to a different registrable domain is a red flag.
                notes.append(f"Redirects within the same domain: {final_host}.")
            else:
                flag(20, f"Redirects to a different domain: {final_host}.")
            notes.append(f"Redirect path: {' -> '.join(hops)}")
    except Exception:
        notes.append("Could not follow the link (unreachable or blocked) — "
                     "an airdrop link that does not resolve is itself a warning sign.")
        flag(10, "Link did not resolve / could not be reached.")

    # --- domain age -----------------------------------------------------------
    age, not_registered = domain_age_days(host)
    if age is None:
        if not_registered:
            notes.append("RDAP reports this domain is not registered — no real project site lives here.")
        else:
            notes.append("Domain age could not be checked (RDAP unreachable from here).")
    elif age < 30:
        flag(25, f"Domain was registered only {age} days ago — brand-new domains are the #1 airdrop-scam signal.")
    elif age < 90:
        flag(15, f"Domain is only {age} days old.")
    elif age < 365:
        flag(5, f"Domain is {age} days old (less than a year).")
    else:
        notes.append(f"Domain is {age} days old.")

    # BUG fixed in v1.0.4: an unknown domain with no red flags scored 0
    # and was labelled "trusted" — e.g. https://example.com came back
    # trusted. Only an exact KNOWN_OFFICIAL match (the early return
    # above) is trusted. A clean unknown domain is "caution": no red
    # flags were found, but it is not a known official site, so it still
    # needs verifying from the project's official channels.
    if score == 0 and not flags:
        notes.append("No red flags found — but this is not a known official "
                     "site, so verify it from the project's official "
                     "channels before interacting.")
    level = "HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW")
    return {"target": url, "host": host, "score": score, "level": level,
            "flags": flags, "notes": notes,
            "verdict": "risky" if level == "HIGH" else "caution"}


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
    # (mint, blacklist, ...) lives in the implementation contract. Resolve the
    # implementation FIRST — Blockscout, then the raw EIP-1967 / legacy zos
    # storage slots — so the ABI scan below always looks at the real logic.
    # (The old order scanned the ABI first and only then checked the storage
    # slots, so a proxy Blockscout didn't list an implementation for had its
    # dangerous functions silently missed.)
    abi = None
    impl_addr = None
    sc = fetch_json(f"{BLOCKSCOUT_API}/smart-contracts/{address}")
    if sc:
        impls = sc.get("implementations") or []
        if impls:
            impl_addr = impls[0].get("address_hash")
        if sc.get("proxy_type"):
            info["proxy_type"] = sc["proxy_type"]
    if not impl_addr:
        for slot in (IMPL_SLOT, ZOS_IMPL_SLOT):
            impl = rpc_call("eth_getStorageAt", [address, slot, "latest"])
            if impl and impl != "0x" + "0" * 64:
                impl_addr = "0x" + impl[-40:]
                break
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
        out = dict(result)
        if "error" not in out:
            # Machine-readable output carries the reminders too — every
            # report, in either format, ends with them.
            out["safety_reminders"] = SAFETY_GUIDANCE
        print(json.dumps(out, indent=2))
        return
    if "error" in result:
        print(f"\n[!] {result['error']}\n")
        print("Safety reminders:")
        for g in SAFETY_GUIDANCE:
            print(f"  * {g}")
        print()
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
