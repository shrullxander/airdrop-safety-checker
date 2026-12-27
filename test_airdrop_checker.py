#!/usr/bin/env python3
"""Tests for airdrop_checker.py — offline, fully mocked.

URL tests mock the redirect fetch (offline) and the RDAP age lookup, so
only the local scoring logic is exercised. Contract tests mock the RPC
node, Sourcify and Blockscout, so they run without network.

    python3 -m unittest test_airdrop_checker.py -v
    python3 test_airdrop_checker.py
"""

import unittest
from unittest.mock import patch

import airdrop_checker as ac

USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
USDC_IMPL = "0x43506849D7C04F9138D1A2050bbF3A0c054402dd"
USDC_OWNER = "0xfcb19e6a322b27c06842a71e8c725399f049ae3a"


def _offline_get(*args, **kwargs):
    raise ConnectionError("mocked offline")


def flag_points(result, needle):
    """Total points from flags whose message contains `needle`."""
    return sum(p for p, m in result.get("flags", []) if needle in m)


class UrlTestCase(unittest.TestCase):
    def setUp(self):
        self._get = patch.object(ac.requests, "get", side_effect=_offline_get)
        self._age = patch.object(ac, "domain_age_days", return_value=(None, False))
        self._get.start()
        self._age.start()

    def tearDown(self):
        self._get.stop()
        self._age.stop()

    # --- trusted official domains -------------------------------------------
    def test_uniswap_org_is_low_trusted(self):
        r = ac.check_url("https://uniswap.org")
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict"], "trusted")
        self.assertEqual(r["flags"], [])

    def test_official_subdomain_is_trusted(self):
        r = ac.check_url("https://app.uniswap.org")
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict"], "trusted")

    def test_newly_added_official_domains_trusted(self):
        for url in ("https://chain.link", "https://base.org", "https://sui.io",
                    "https://hyperliquid.xyz", "https://ledger.com",
                    "https://avax.network", "https://polymarket.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v103_official_domains_trusted(self):
        for url in ("https://ton.org", "https://pump.fun", "https://world.org",
                    "https://safe.global", "https://mexc.com",
                    "https://bscscan.com", "https://solflare.com",
                    "https://walletconnect.com", "https://rocketpool.net",
                    "https://soneium.org", "https://abstract.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v104_official_domains_trusted(self):
        for url in ("https://li.fi", "https://0x.org", "https://hop.exchange",
                    "https://velodrome.finance", "https://aerodrome.finance",
                    "https://cowswap.exchange", "https://paraswap.io",
                    "https://kyberswap.com", "https://defillama.com",
                    "https://l2beat.com", "https://exodus.com",
                    "https://keplr.app", "https://argent.xyz",
                    "https://rainbow.me", "https://deribit.com",
                    "https://bitmex.com", "https://squidrouter.com",
                    "https://orbiter.finance", "https://matcha.xyz",
                    "https://redstone.finance", "https://messari.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v105_official_domains_trusted(self):
        # v1.1.0 correction: polkadot.com was listed here since
        # v1.0.5 but is a messaging app, not the Polkadot network —
        # it is removed from the official list (see the note at its
        # old entry in airdrop_checker.py) and polkadot.network is
        # the official domain.
        for url in ("https://ethereum.org", "https://bitcoin.org",
                    "https://dogecoin.com", "https://litecoin.org",
                    "https://getmonero.org", "https://z.cash",
                    "https://cardano.org",
                    "https://kusama.network", "https://hedera.com",
                    "https://algorand.com", "https://flow.com",
                    "https://tezos.com", "https://sei.io",
                    "https://injective.com", "https://zetachain.com",
                    "https://tether.to", "https://circle.com",
                    "https://paxos.com", "https://yearn.fi",
                    "https://convexfinance.com", "https://aura.finance",
                    "https://beefy.finance", "https://liquity.org",
                    "https://alchemix.fi", "https://maple.finance",
                    "https://gearbox.fi", "https://aevo.xyz",
                    "https://camelot.exchange", "https://quickswap.exchange",
                    "https://spooky.fi", "https://celer.network",
                    "https://axelar.network", "https://rango.exchange",
                    "https://hashflow.com", "https://certik.com",
                    "https://openzeppelin.com", "https://consensys.io",
                    "https://hardhat.org", "https://blockscout.com",
                    "https://tenderly.co", "https://quicknode.com",
                    "https://thirdweb.com", "https://metaplex.com",
                    "https://meteora.ag", "https://step.finance",
                    "https://switchboard.xyz", "https://dymension.xyz",
                    "https://unstoppabledomains.com", "https://space.id",
                    "https://warpcast.com", "https://braavos.app",
                    "https://blockchain.com", "https://coincheck.com",
                    "https://bitflyer.com", "https://poloniex.com",
                    "https://rarible.com", "https://superrare.com",
                    "https://artblocks.io", "https://mirror.xyz",
                    "https://gnosis.io", "https://gitcoin.co",
                    "https://flashbots.net", "https://arweave.org",
                    "https://filecoin.io", "https://flipsidecrypto.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v106_official_domains_trusted(self):
        for url in ("https://fantom.foundation", "https://moonbeam.network",
                    "https://astar.network", "https://kava.io",
                    "https://cronos.org", "https://iotex.io",
                    "https://harmony.one", "https://multiversx.com",
                    "https://neo.org", "https://waves.tech",
                    "https://zilliqa.com", "https://vechain.org",
                    "https://theta.tv", "https://chiliz.com",
                    "https://iota.org", "https://oasisprotocol.org",
                    "https://secret.network", "https://immutable.com",
                    "https://roninchain.com", "https://skale.space",
                    "https://euler.finance", "https://spark.fi",
                    "https://silo.finance", "https://radiant.capital",
                    "https://venus.io", "https://benqi.fi",
                    "https://traderjoexyz.com", "https://pangolin.exchange",
                    "https://apeswap.finance", "https://biswap.org",
                    "https://woofi.com", "https://vertexprotocol.com",
                    "https://notional.finance", "https://olympusdao.finance",
                    "https://coinone.co.kr", "https://korbit.co.kr",
                    "https://bitbank.cc", "https://bitso.com",
                    "https://luno.com", "https://zebpay.com",
                    "https://wazirx.com", "https://coindcx.com",
                    "https://bitkub.com", "https://indodax.com",
                    "https://glassnode.com", "https://cryptocompare.com",
                    "https://santiment.net", "https://intotheblock.com",
                    "https://chainalysis.com", "https://elliptic.co",
                    "https://trmlabs.com", "https://goldsky.com",
                    "https://covalenthq.com", "https://ankr.com",
                    "https://relay.link", "https://socket.tech",
                    "https://connext.network", "https://looksrare.org",
                    "https://x2y2.io", "https://layer3.xyz",
                    "https://rabbithole.gg", "https://guild.xyz",
                    "https://axieinfinity.com", "https://usdd.io",
                    "https://angle.money", "https://firstdigital.com",
                    "https://trailofbits.com", "https://quantstamp.com",
                    "https://hacken.io", "https://slowmist.io",
                    "https://peckshield.com", "https://immunefi.com",
                    "https://onekey.so", "https://safepal.com",
                    "https://subwallet.app", "https://talisman.xyz",
                    "https://novawallet.io", "https://token.im"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v107_official_domains_trusted(self):
        for url in ("https://bnbchain.org", "https://initia.xyz",
                    "https://somnia.network", "https://plume.org",
                    "https://inkonchain.com", "https://unichain.org",
                    "https://katana.network", "https://tempo.xyz",
                    "https://arc.network", "https://risechain.com",
                    "https://hemi.xyz", "https://nillion.com",
                    "https://bob.build", "https://lisk.com",
                    "https://celo.org", "https://mode.network",
                    "https://sophon.xyz", "https://xdc.network",
                    "https://kujira.network", "https://stargaze.zone",
                    "https://agoric.com", "https://penumbra.zone",
                    "https://evmos.org", "https://canto.io",
                    "https://centrifuge.io", "https://goldfinch.finance",
                    "https://truefi.io", "https://clearpool.finance",
                    "https://lifinity.io", "https://saros.finance",
                    "https://marginfi.com", "https://solend.fi",
                    "https://zeta.markets", "https://flash.trade",
                    "https://adrena.trade", "https://perpetual.finance",
                    "https://gains.trade", "https://mux.network",
                    "https://lyra.finance", "https://dopex.io",
                    "https://electrum.org", "https://sparrowwallet.com",
                    "https://bluewallet.io", "https://wasabiwallet.io",
                    "https://mycelium.com", "https://atomicwallet.io",
                    "https://coinomi.com", "https://guarda.com",
                    "https://enjin.io", "https://coin98.com",
                    "https://bitkeep.com", "https://senderwallet.io",
                    "https://digifinex.com", "https://bitrue.com",
                    "https://ascendex.com", "https://bitvavo.com",
                    "https://cex.io", "https://paxful.com",
                    "https://coinspot.com.au", "https://swyftx.com",
                    "https://coins.ph", "https://bit2me.com",
                    "https://kaiko.com", "https://amberdata.io",
                    "https://coinmetrics.io", "https://moralis.io",
                    "https://chainstack.com", "https://lava.network",
                    "https://pokt.network", "https://subquery.network",
                    "https://dappradar.com", "https://cryptorank.io",
                    "https://bittensor.com", "https://render.network",
                    "https://akash.network", "https://grass.io",
                    "https://availproject.org", "https://gensyn.ai"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v108_official_domains_trusted(self):
        for url in ("https://story.foundation", "https://quai.network",
                    "https://aleo.org", "https://aztec.network",
                    "https://minaprotocol.com", "https://stacks.co",
                    "https://nervos.org", "https://confluxnetwork.org",
                    "https://kaia.io", "https://coredao.org",
                    "https://b3.fun", "https://zircuit.com",
                    "https://fluid.io", "https://moonwell.fi",
                    "https://zerolend.xyz", "https://ionic.money",
                    "https://kinetix.finance", "https://saucerswap.finance",
                    "https://helixapp.com", "https://apex.exchange",
                    "https://grvt.io", "https://paradex.trade",
                    "https://extended.exchange", "https://lighter.xyz",
                    "https://bitcoin.com", "https://bitopro.com",
                    "https://max-exchange.com", "https://btse.com",
                    "https://probit.com", "https://deepcoin.com",
                    "https://okto.tech", "https://sequence.xyz",
                    "https://privy.io", "https://dynamic.xyz",
                    "https://magic.link", "https://web3auth.io",
                    "https://supra.com", "https://everclear.org",
                    "https://hyperlane.xyz", "https://omni.network",
                    "https://union.build", "https://polymerlabs.org",
                    "https://nosana.io", "https://fluence.network",
                    "https://spheron.network", "https://storj.io",
                    "https://sia.tech", "https://sound.xyz",
                    "https://audius.co", "https://paragraph.xyz",
                    "https://orb.club", "https://phaver.com",
                    "https://decentraland.org", "https://sherlock.xyz",
                    "https://code4rena.com", "https://cantina.xyz",
                    "https://secure3.io", "https://verichains.io",
                    "https://chainsecurity.com", "https://zellic.io",
                    "https://spearbit.com", "https://reserve.org",
                    "https://gyro.money", "https://agora.finance",
                    "https://mountainprotocol.com", "https://m0.org",
                    "https://tally.xyz", "https://boardroom.io",
                    "https://daodao.zone", "https://aragon.org",
                    "https://colony.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v109_official_domains_trusted(self):
        for url in ("https://kaspa.org", "https://xrpl.org",
                    "https://ripple.com", "https://stellar.org",
                    "https://internetcomputer.org",
                    "https://ravencoin.org", "https://digibyte.org",
                    "https://bitcoincash.org", "https://nimiq.com",
                    "https://oasys.games", "https://peaq.network",
                    "https://shardeum.org", "https://manta.network",
                    "https://e.cash", "https://golem.network",
                    "https://superfluid.finance", "https://sablier.com",
                    "https://prismafinance.com",
                    "https://gravita.finance", "https://tokemak.xyz",
                    "https://redacted.finance",
                    "https://defisaver.com", "https://instadapp.io",
                    "https://snowtrace.io", "https://solana.fm",
                    "https://solanabeach.io", "https://celoscan.io",
                    "https://ftmscan.com", "https://lineascan.build",
                    "https://blastscan.io", "https://scrollscan.com",
                    "https://berascan.com", "https://sonicscan.org",
                    "https://helius.dev", "https://syndica.io",
                    "https://wormholescan.io", "https://growthepie.xyz",
                    "https://primeintellect.ai",
                    "https://nousresearch.com", "https://allora.network",
                    "https://humanityprotocol.com",
                    "https://levelusd.xyz", "https://fuzzland.io",
                    "https://osec.io", "https://codehawks.com",
                    "https://cyfrin.io",
                    "https://runtimeverification.com",
                    "https://hexens.io", "https://mixbytes.io",
                    "https://abdk.consulting", "https://dedaub.com",
                    "https://blocksec.com", "https://gopluslabs.io",
                    "https://scamsniffer.io", "https://revoke.cash",
                    "https://forta.org", "https://ambire.com",
                    "https://blocto.app", "https://mathwallet.org",
                    "https://tokenpocket.pro", "https://gridplus.io",
                    "https://keystonewallet.com",
                    "https://dcentwallet.com", "https://hitbtc.com",
                    "https://exmo.com", "https://latoken.com",
                    "https://zb.com", "https://coinmetro.com",
                    "https://btcc.com", "https://godsunchained.com",
                    "https://splinterlands.com", "https://illuvium.io",
                    "https://treasure.lol", "https://sudoswap.xyz",
                    "https://nftx.io", "https://simplehash.com",
                    "https://poap.xyz", "https://nouns.wtf",
                    "https://nouns.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_unknown_clean_domain_not_trusted(self):
        # v1.0.4 bug fix: an unknown domain with no red flags scored 0
        # and was labelled "trusted" (https://example.com came back
        # trusted). Only an exact known-official match is trusted.
        class _Resp:
            def __init__(self):
                self.url = "https://example.com/"
                self.history = []
            def close(self):
                pass
        with patch.object(ac.requests, "get", return_value=_Resp()), \
                patch.object(ac, "domain_age_days", return_value=(1500, False)):
            r = ac.check_url("https://example.com")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict"], "caution")
        self.assertIn("not a known official site", " ".join(r["notes"]))

    # --- typo-squatting ------------------------------------------------------
    def test_typosquat_distance1(self):
        for url in ("https://uniswapp.org", "https://lid0.fi"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
                self.assertEqual(r["level"], "MEDIUM")

    def test_typosquat_distance2(self):
        for url in ("https://uinswap.org", "https://metamask.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v104_domain(self):
        # One-char-off against the v1.0.4 domains.
        for url in ("https://velodromee.finance", "https://defillamaa.com",
                    "https://keplrr.app", "https://li.fii"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        for url in ("https://aerodorme.finance", "https://mesasri.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v105_domain(self):
        # One-char-off against the v1.0.5 domains (ethereum.org is the
        # classic: etherium.org is a long-running phishing domain).
        # v1.1.0: polkadott.com was replaced — polkadot.com is no
        # longer official (it is a messaging app, now a brand
        # collision), so the 1-char-off case uses algorand.com.
        for url in ("https://etherium.org", "https://bitcoiin.org",
                    "https://tetherr.to", "https://circlle.com",
                    "https://cardanno.org", "https://algoramd.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        # Transpositions are distance 2 (two substitutions).
        for url in ("https://tzeos.com", "https://flwo.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v109_domain(self):
        # One-char-off against the v1.0.9 domains.
        for url in ("https://kaspaa.org", "https://xrppl.org",
                    "https://ripplee.com", "https://stellarr.org",
                    "https://internetcomputerr.org",
                    "https://ravencoinn.org", "https://digibytee.org",
                    "https://bitcoincashh.org", "https://nimiqq.com",
                    "https://oasyss.games", "https://peaqq.network",
                    "https://shardeumm.org", "https://mantaa.network",
                    "https://golemm.network",
                    "https://superfluidd.finance", "https://sablierr.com",
                    "https://prismafinancee.com",
                    "https://gravitaa.finance", "https://tokemakk.xyz",
                    "https://redactedd.finance",
                    "https://defisaverr.com", "https://instadappp.io",
                    "https://snowtracee.io", "https://solanaa.fm",
                    "https://solanabeachh.io", "https://celoscann.io",
                    "https://ftmscann.com", "https://lineascann.build",
                    "https://blastscann.io", "https://scrollscann.com",
                    "https://berascann.com", "https://sonicscann.org",
                    "https://heliuss.dev", "https://syndicaa.io",
                    "https://wormholescann.io",
                    "https://growthepiee.xyz",
                    "https://primeintellectt.ai",
                    "https://nousresearchh.com",
                    "https://alloraa.network",
                    "https://humanityprotocoll.com",
                    "https://levelusdd.xyz", "https://fuzzlandd.io",
                    "https://osecc.io", "https://codehawkss.com",
                    "https://cyfrinn.io",
                    "https://runtimeverificationn.com",
                    "https://hexenss.io", "https://mixbytess.io",
                    "https://abdkk.consulting", "https://dedaubb.com",
                    "https://blocksecc.com", "https://gopluslabss.io",
                    "https://scamsnifferr.io", "https://revokee.cash",
                    "https://fortaa.org", "https://ambiree.com",
                    "https://bloctoo.app", "https://mathwallett.org",
                    "https://tokenpockett.pro", "https://gridpluss.io",
                    "https://keystonewallett.com",
                    "https://dcentwallett.com", "https://hitbtcc.com",
                    "https://exmoo.com", "https://latokenn.com",
                    "https://zbb.com", "https://coinmetroo.com",
                    "https://btccc.com",
                    "https://godsunchainedd.com",
                    "https://splinterlandss.com",
                    "https://illuviumm.io", "https://treasuree.lol",
                    "https://sudoswapp.xyz", "https://nftxx.io",
                    "https://simplehashh.com", "https://poapp.xyz",
                    "https://nounss.wtf", "https://nounss.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        # Transpositions are distance 2.
        for url in ("https://kapsa.org", "https://rippel.com",
                    "https://stlelar.org", "https://matna.network",
                    "https://rveoke.cash", "https://fotra.org"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v108_domain(self):
        # One-char-off against the v1.0.8 domains.
        for url in ("https://storyy.foundation", "https://quaii.network",
                    "https://aleoo.org", "https://aztecc.network",
                    "https://minaprotocoll.com", "https://stackss.co",
                    "https://nervoss.org", "https://confluxnetworkk.org",
                    "https://kaiaa.io", "https://coredaoo.org",
                    "https://b33.fun", "https://zircuitt.com",
                    "https://fluidd.io", "https://moonwelll.fi",
                    "https://bitcoinn.com", "https://sequencee.xyz",
                    "https://privyy.io", "https://supraa.com",
                    "https://hyperlanee.xyz", "https://sherlockk.xyz",
                    "https://code4renaa.com", "https://tallyy.xyz",
                    "https://reservee.org"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        # Transpositions are distance 2.
        for url in ("https://stroy.foundation", "https://fulid.io",
                    "https://kaai.io", "https://talyl.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v107_domain(self):
        # One-char-off against the v1.0.7 domains.
        for url in ("https://bnbchaiin.org", "https://initiaa.xyz",
                    "https://somniaa.network", "https://plumee.org",
                    "https://unichainn.org", "https://celoo.org",
                    "https://liskk.com", "https://centrifugee.io",
                    "https://electrumm.org", "https://bitruee.com",
                    "https://kaikoo.com", "https://bittensorr.com",
                    "https://renderr.network"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        # Transpositions are distance 2.
        for url in ("https://bnbchian.org", "https://ceol.org",
                    "https://unichina.org", "https://kiako.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_v106_domain(self):
        # One-char-off against the v1.0.6 domains.
        for url in ("https://cronnos.org", "https://multiversxx.com",
                    "https://fantom.foundatio", "https://glassnodde.com",
                    "https://bitsoo.com", "https://roninchainn.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        # Transposition is distance 2.
        for url in ("https://skale.spcae", "https://axieinifnity.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    def test_typosquat_of_newly_added_domain(self):
        # chain.linx is one char away from the new official chain.link.
        r = ac.check_url("https://chain.linx")
        self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])

    def test_typosquat_variants_v103(self):
        # New typo-squat variants observed in the wild: doubled letter,
        # transposition, and one-char-off against the v1.0.3 domains.
        for url in ("https://tonn.org", "https://pump.funn",
                    "https://metamaskk.io", "https://binancee.com",
                    "https://coinbasse.com", "https://solflarre.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])
        for url in ("https://abstrcat.xyz", "https://soneuim.org"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "possible typo-squat"), 20, r["flags"])

    # --- brand abuse ---------------------------------------------------------
    def test_brand_inside_other_domain(self):
        r = ac.check_url("https://uniswap-claim-free.xyz")
        self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])
        self.assertEqual(r["level"], "HIGH")

    def test_brand_as_subdomain_label(self):
        r = ac.check_url("https://uniswap.org.evil.com")
        self.assertEqual(flag_points(r, "brand name in a subdomain"), 20, r["flags"])

    def test_jupiter_brand_alias_regression(self):
        # v1.0.2 bug fix: Jupiter's site is jup.ag, so the brand is
        # "jupiter", not "jup". Before the fix this scored 10 (LOW).
        r = ac.check_url("https://jupiter-claim.ag")
        self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])
        self.assertEqual(r["level"], "MEDIUM")

    def test_short_brand_token_match(self):
        # Short brands (jup, ens, sky) match only as a whole token/label.
        for url in ("https://jup-claim.ag", "https://ens-claim.com",
                    "https://sky-airdrop.money"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["level"], "MEDIUM")

    def test_short_brand_no_false_positive(self):
        # "ens" inside "consensus" and "sky" inside "bluesky" are not
        # whole tokens, so they must NOT trigger the brand check.
        for url in ("https://consensus.xyz", "https://bluesky-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])

    def test_brand_substring_no_false_positive_v103(self):
        # v1.0.3 bug fix: the old raw-substring brand match false-positived
        # on ordinary words containing a short brand — python.org (Pyth),
        # database.com (Base), lenscrafters.com (Lens), scrolling.com
        # (Scroll), blurt.blog (Blur) all scored MEDIUM (30). None of
        # these may get any brand points now.
        for url in ("https://python.org", "https://database.com",
                    "https://lenscrafters.com", "https://scrolling.com",
                    "https://blurt.blog", "https://baseball-news.com",
                    "https://worldcoin.org", "https://toncoin.com",
                    "https://pumpkin-patch.org"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertLessEqual(r["score"], 10, r)

    def test_brand_glued_to_scam_word_v103(self):
        # The same fix must still catch a brand glued to a scam word with
        # no separator — including short brands, which the old code missed
        # entirely (ensairdrop.com scored LOW 10 before the fix).
        for url in ("https://uniswapclaim.xyz", "https://claimuniswap.com",
                    "https://ensairdrop.com", "https://skyairdrop.money",
                    "https://pumpclaim.fun", "https://getbase.app"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_new_scam_words_glued_v108(self):
        # v1.0.8: "sweepstakes" / "raffle" / "lottery" / "jackpot" /
        # "winner" / "winners" / "selected" / "exclusive" / "limited" /
        # "urgent" / "migrate" / "migration" / "upgrade" are the
        # wording airdrop scams now use for fake lottery / winner /
        # migration / upgrade claim pages — a brand glued to one of
        # them is a scam pattern.
        for url in ("https://uniswapsweepstakes.com",
                    "https://ensraffle.com",
                    "https://baselottery.com",
                    "https://uniswapjackpot.xyz",
                    "https://jupiterwinner.com",
                    "https://enswinners.xyz",
                    "https://uniswapselected.com",
                    "https://baseexclusive.app",
                    "https://uniswaplimited.com",
                    "https://jupiterurgent.xyz",
                    "https://uniswapmigrate.com",
                    "https://ensmigration.xyz",
                    "https://metamaskupgrade.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_new_scam_words_glued_v109(self):
        # v1.0.9: "kyc" / "verification" / "secure" / "update" /
        # "restore" / "recover" / "recovery" / "sync" / "import" /
        # "backup" / "seed" / "phrase" / "unlock" / "activate" /
        # "confirm" / "approve" / "gas" / "refund" /
        # "compensation" / "insurance" / "vote" / "governance" /
        # "delegate" / "stake" are the wording airdrop/wallet scams
        # now use for fake wallet-verification, seed-phrase-phishing
        # and fake-governance claim pages — a brand glued to one of
        # them is a scam pattern.
        for url in ("https://uniswapkyc.com",
                    "https://ensverification.xyz",
                    "https://jupitersecure.com",
                    "https://uniswapupdate.xyz",
                    "https://metamaskrestore.com",
                    "https://uniswaprecover.xyz",
                    "https://ensrecovery.com",
                    "https://basesync.app",
                    "https://metamaskimport.com",
                    "https://uniswapbackup.xyz",
                    "https://jupiterseed.com",
                    "https://ensphrase.xyz",
                    "https://baseunlock.app",
                    "https://uniswapactivate.com",
                    "https://jupiterconfirm.xyz",
                    "https://ensapprove.com",
                    "https://basegas.app",
                    "https://uniswaprefund.xyz",
                    "https://jupitercompensation.com",
                    "https://ensinsurance.xyz",
                    "https://uniswapvote.com",
                    "https://basegovernance.app",
                    "https://jupiterdelegate.xyz",
                    "https://ensstake.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_brand_collision_domains_v109(self):
        # v1.0.9 bug fix: these registrable domains share a brand
        # word with a crypto project but belong to a different,
        # established company (Sky Group, Plume WiFi, Mode Analytics,
        # INK news, Tempo, B3, Suishouji, CELO, ONDO socks, Katana,
        # SOPHON, Stellar Holdings, Manta, Revoke, Ben Forta). Before
        # the fix sky.com scored HIGH (50), ink.com HIGH (50) and the
        # rest MEDIUM (30) as brand abuse. They must get no brand
        # points and no typo-squat points (sky.com is 2 edits from
        # okx.com, ink.com 2 from ankr.com, sui.com 2 from sui.io —
        # coincidence, not a lookalike). Score is 10: only "link did
        # not resolve" (mocked offline). They are still NOT trusted —
        # none is in KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://sky.com", "https://plume.com",
                    "https://mode.com", "https://ink.com",
                    "https://tempo.com", "https://b3.com",
                    "https://sui.com", "https://celo.com",
                    "https://ondo.com", "https://katana.com",
                    "https://sophon.com", "https://stellar.com",
                    "https://manta.com", "https://revoke.com",
                    "https://forta.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://sky-claim.com", "https://plume-claim.org",
                    "https://mode-airdrop.com",
                    "https://stellar-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...a different brand in a subdomain of a collision domain
        # is still flagged...
        r = ac.check_url("https://uniswap.sky.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a one-char-off lookalike of the crypto brand itself
        # still flags as a typo-squat.
        r = ac.check_url("https://skyy.money")
        self.assertEqual(flag_points(r, "typo-squat"), 35, r["flags"])

    def test_backslash_in_authority_is_not_trusted_v108(self):
        # v1.0.8 bug fix: browsers treat "\" as "/" in http(s) URLs
        # (WHATWG URL spec), but urlparse() does not — so
        # https://evil.com\@uniswap.org/ parsed with hostname
        # "uniswap.org" and scored TRUSTED (0), while a browser
        # actually visits evil.com. The URL is normalized the way a
        # browser would before parsing, so this must never be trusted
        # and the host must be evil.com.
        r = ac.check_url("https://evil.com\\@uniswap.org/")
        self.assertNotEqual(r["verdict"], "trusted")
        self.assertEqual(r["host"], "evil.com")
        # The reverse direction really does go to uniswap.org (the
        # backslash becomes a path separator after the host), so it
        # stays trusted — the fix must not over-correct.
        r = ac.check_url("https://uniswap.org\\@evil.com/")
        self.assertEqual(r["verdict"], "trusted")
        self.assertEqual(r["host"], "uniswap.org")
        # A tab inside the host is stripped by browsers too, so
        # https://uniswap<TAB>.org is uniswap.org, not unknown.
        r = ac.check_url("https://uniswap\t.org")
        self.assertEqual(r["verdict"], "trusted")
        self.assertEqual(r["host"], "uniswap.org")

    def test_new_scam_words_glued_v107(self):
        # v1.0.7: "spin" / "wheel" / "vault" / "bridge" / "early" /
        # "access" / "register" / "support" are the wording airdrop
        # scams now use for fake spin-wheel / vault / bridge /
        # early-access claim pages — a brand glued to one of them
        # is a scam pattern.
        for url in ("https://uniswapspin.xyz",
                    "https://jupiterwheel.com",
                    "https://ensvault.xyz",
                    "https://uniswapbridge.com",
                    "https://baseearly.app",
                    "https://uniswapaccess.com",
                    "https://ensregister.xyz",
                    "https://metamasksupport.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_brand_glued_in_subdomain_v107(self):
        # v1.0.7 bug fix: the glued-brand check only ran over tokens
        # of the registrable domain, so uniswapclaim.evil.com scored
        # LOW (10) while uniswapclaim.xyz was caught — the same glue
        # hidden in a subdomain slipped through. It must be caught
        # now, with the same +20. A brand glued to a NON-scam word
        # in a subdomain (uniswapdocs) must still NOT be flagged.
        for url in ("https://uniswapclaim.evil.com",
                    "https://claimuniswap.evil.com",
                    "https://ensairdrop.evil.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])
                self.assertEqual(r["level"], "MEDIUM")
        r = ac.check_url("https://uniswapdocs.example.com")
        self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        self.assertEqual(r["score"], 10, r)

    def test_new_scam_words_glued_v106(self):
        # v1.0.6: "waitlist" / "whitelist" / "quest" / "quests" /
        # "lucky" / "staking" / "tasks" are the wording airdrop scams
        # now use for fake allowlist / task / staking claim pages — a
        # brand glued to one of them is a scam pattern.
        for url in ("https://uniswapwaitlist.com",
                    "https://jupiterwhitelist.xyz",
                    "https://ensquest.com",
                    "https://basequests.app",
                    "https://uniswaplucky.xyz",
                    "https://jupiterstaking.com",
                    "https://enstasks.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_new_scam_words_glued_v105(self):
        # v1.0.5: "season" / "phase" / "round" / "points" / "checker"
        # are the wording airdrop scams now use for a fake "season 2 /
        # phase 2" claim page — a brand glued to one of them is a scam
        # pattern.
        for url in ("https://uniswapseason.xyz",
                    "https://basepoints.app",
                    "https://jupiterphase.com",
                    "https://ensround.xyz",
                    "https://uniswapchecker.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_confusables_specific_message_v105(self):
        # v1.0.5 bug fix: the Cyrillic/Greek check was an `elif` after
        # the non-ASCII branch, so it could never fire — the specific
        # homograph message was dead code. A Cyrillic lookalike (here
        # U+0430 CYRILLIC SMALL LETTER A in "uniswap") must get the
        # specific message, not the generic punycode one.
        r = ac.check_url("https://unisw\u0430p.org")
        self.assertEqual(flag_points(r, "lookalike letters"), 40, r["flags"])
        self.assertEqual(flag_points(r, "punycode"), 0, r["flags"])
        self.assertEqual(r["level"], "HIGH")

    def test_zcash_single_char_brand_guard_v105(self):
        # v1.0.5: z.cash adds the one-character label brand "z" unless
        # it is skipped — z.com is a legit domain and must get no
        # brand points. The "zcash" name brand still protects
        # zcash-claim.com.
        r = ac.check_url("https://z.com")
        self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        r = ac.check_url("https://zcash-claim.com")
        self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_new_scam_words_glued_v104(self):
        # v1.0.4: "snapshot" / "allocation" / "eligible" / "eligibility" /
        # "distribution" are the wording airdrop scams use for a fake
        # allocation page — a brand glued to one of them is a scam pattern.
        for url in ("https://uniswapallocation.xyz",
                    "https://jupitersnapshot.com",
                    "https://enseligible.com",
                    "https://snapshotuniswap.org",
                    "https://basedistribution.app"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    # --- suspicious TLDs -----------------------------------------------------
    def test_new_suspicious_tlds(self):
        for tld in ("shop", "link", "club", "store", "space", "website",
                    "tech", "press", "host", "monster", "pro", "art", "fan",
                    "love", "wiki", "ink", "lol", "uno", "vip", "one",
                    "bond", "casa", "pw", "cc", "cfd", "xin", "qpon",
                    "garden", "digital", "beer", "biz", "asia", "su"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v109_new_suspicious_tlds(self):
        for tld in ("tube", "video", "audio", "photo", "photos",
                    "directory", "enterprises", "holdings",
                    "ventures", "bet", "casino", "poker", "xxx",
                    "sale", "deals", "games"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v110_official_domains_trusted(self):
        for url in ("https://sonic.xyz", "https://mantrachain.io",
                    "https://xdc.org", "https://merlinchain.io",
                    "https://bouncebit.io", "https://nibiru.fi",
                    "https://neutron.org", "https://juno.network",
                    "https://astroport.fi", "https://gravity.xyz",
                    "https://tempo.xyz", "https://avalanche.network",
                    "https://avalanche.com", "https://tron.network",
                    "https://polkadot.network", "https://aptos.dev",
                    "https://stakedao.org", "https://badger.finance",
                    "https://badger.com", "https://ajna.finance",
                    "https://superstate.co", "https://superstate.com",
                    "https://resolv.xyz", "https://sperax.io",
                    "https://yala.xyz", "https://tac.build",
                    "https://openocean.finance", "https://cash.app",
                    "https://bebop.xyz", "https://enso.finance",
                    "https://thena.fi", "https://ramses.exchange",
                    "https://vooi.io", "https://symm.io",
                    "https://sushi.com", "https://dodoex.io",
                    "https://variational.io", "https://livepeer.org",
                    "https://oceanprotocol.com", "https://fetch.ai",
                    "https://helium.com", "https://bandprotocol.com",
                    "https://dia.org", "https://chroniclelabs.org",
                    "https://singularitynet.io",
                    "https://hivemapper.com",
                    "https://omniflix.network", "https://cudos.org",
                    "https://desmos.network", "https://zapper.xyz",
                    "https://routerprotocol.com",
                    "https://magpiexyz.io",
                    "https://symbiosis.finance",
                    "https://quicksilver.zone",
                    "https://coolwallet.io", "https://secuxtech.com",
                    "https://ellipal.com", "https://bitbox.swiss",
                    "https://blockstream.com", "https://keepkey.com",
                    "https://muun.com", "https://phoenix.acinq.co",
                    "https://acinq.co",
                    "https://breez.technology", "https://zeusln.com",
                    "https://alby.co", "https://phantom.com",
                    "https://etoro.com", "https://robinhood.com",
                    "https://webull.com", "https://woox.io",
                    "https://backpack.exchange",
                    "https://sandbox.game", "https://apecoin.com",
                    "https://yuga.com", "https://slowmist.com",
                    "https://blockaid.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v110_new_suspicious_tlds(self):
        for tld in ("discount", "promo", "porn", "rip", "delivery",
                    "events", "expert", "flights", "fund", "gifts",
                    "news", "pet", "tax", "tips", "tours", "voyage"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v110(self):
        # v1.1.0: "validate" / "validation" / "authenticate" /
        # "auth" / "sign" / "signature" / "bind" / "linking" /
        # "check" / "checking" / "claiming" / "airdrops" /
        # "giveaways" / "drops" / "faucet" / "testnet" / "mainnet" /
        # "withdraw" / "withdrawal" / "payout" are the wording
        # airdrop/wallet scams now use for fake verification,
        # sign-in and payout claim pages — a brand glued to one of
        # them is a scam pattern.
        for url in ("https://uniswapvalidate.com",
                    "https://uniswapvalidation.xyz",
                    "https://ensauthenticate.com",
                    "https://uniswapauth.xyz",
                    "https://uniswapsign.com",
                    "https://uniswapsignature.xyz",
                    "https://uniswapbind.com",
                    "https://uniswaplinking.xyz",
                    "https://uniswapcheck.com",
                    "https://enschecking.xyz",
                    "https://uniswapclaiming.com",
                    "https://ensairdrops.xyz",
                    "https://uniswapgiveaways.com",
                    "https://basedrops.app",
                    "https://uniswapfaucet.xyz",
                    "https://uniswaptestnet.com",
                    "https://uniswapmainnet.xyz",
                    "https://enswithdraw.com",
                    "https://uniswapwithdrawal.xyz",
                    "https://enspayout.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_glued_brand_junk_separator_v110(self):
        # v1.1.0 bug fix: the glued-brand check required the
        # remainder to be EXACTLY a scam word, so one junk character
        # defeated it — uniswapxclaim.evil-example.com scored LOW
        # (10) while uniswapclaim.xyz was caught. A remainder that
        # starts or ends with a 4+ letter scam word with at most 2
        # junk characters now counts too. "uniswaplearn" flags as
        # well (remainder "learn" ends with "earn", 1 junk char) —
        # a brand glued to a learn-to-earn word is the pattern, not
        # a real product name. The pinned false positives still
        # pass: "database" (remainder "data"), "python" ("on"),
        # "consensus" ("cons"/"us"), "lenscrafters" ("crafters"),
        # "scrolling" ("ing"), "blurt" ("t") and "baseswap"
        # ("swap", deliberately not a scam word) get no brand
        # points at all.
        for url in ("https://uniswapxclaim.evil-example.com",
                    "https://uniswapclaimx.com",
                    "https://claimuniswapx.com",
                    "https://uniswap2xairdrop.com",
                    "https://uniswapx2claim.com",
                    "https://uniswaplearn.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])
        for url in ("https://python.org", "https://database.com",
                    "https://consensus.xyz",
                    "https://lenscrafters.com",
                    "https://scrolling.com", "https://blurt.blog",
                    "https://baseswap.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])

    def test_brand_collision_domains_v110(self):
        # v1.1.0: these registrable domains share a brand word with
        # a newly added official domain but belong to a different,
        # established company (Sonic ISP, Zapper payments, Aptos
        # POS, BackPack travel, Polkadot messaging, Fetch Rewards,
        # Dia & Co, Schneider TAC, TRON Secure Email, Juno ISP,
        # Cash loans, Cash App's alternate domain, Quicksilver
        # Software, Stora Enso, Gravity, Desmos Studio). They must
        # get no brand points and no typo-squat points. Score is 10:
        # only "link did not resolve" (mocked offline). They are
        # still NOT trusted — none is in KNOWN_OFFICIAL — so the
        # verdict is caution.
        for url in ("https://sonic.com", "https://zapper.com",
                    "https://aptos.com", "https://backpack.com",
                    "https://polkadot.com", "https://fetch.com",
                    "https://dia.com", "https://tac.com",
                    "https://tron.com", "https://juno.com",
                    "https://cash.com", "https://cashapp.com",
                    "https://quicksilver.com", "https://enso.com",
                    "https://gravity.com", "https://desmos.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://sonic-claim.com", "https://cash-claim.com",
                    "https://tron-airdrop.com", "https://fetch-claim.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.sonic.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v111_new_official_domains_trusted(self):
        for url in ("https://orderly.network", "https://uma.xyz",
                    "https://altlayer.io", "https://noble.xyz",
                    "https://layerswap.io", "https://skip.money",
                    "https://kwenta.io", "https://perennial.finance",
                    "https://huma.finance", "https://harvest.finance",
                    "https://premia.finance",
                    "https://seamlessprotocol.com",
                    "https://bancor.network",
                    "https://abracadabra.money",
                    "https://equilibria.fi", "https://backed.fi",
                    "https://originprotocol.com",
                    "https://ostium.app", "https://vest.exchange",
                    "https://bluefin.io", "https://synfutures.com",
                    "https://succinct.xyz", "https://risczero.com",
                    "https://sourcify.dev", "https://getfoundry.sh",
                    "https://mempool.space", "https://mintscan.io",
                    "https://ethplorer.io", "https://suiscan.xyz",
                    "https://starkscan.co",
                    "https://leather.io", "https://frontier.xyz",
                    "https://ctrl.xyz", "https://enkrypt.io",
                    "https://frame.sh", "https://taho.xyz",
                    "https://gemwallet.com", "https://xaman.app",
                    "https://cosmostation.io",
                    "https://uphold.com", "https://bitgo.com",
                    "https://fireblocks.com", "https://anchorage.com",
                    "https://changelly.com", "https://simpleswap.io",
                    "https://changenow.io", "https://moonpay.com",
                    "https://transak.com", "https://mercuryo.io",
                    "https://foundation.app",
                    "https://niftygateway.com", "https://hey.xyz",
                    "https://bigtime.gg", "https://mythicalgames.com",
                    "https://pixels.xyz", "https://parallel.life",
                    "https://staratlas.com",
                    "https://salusec.io", "https://beosin.com",
                    "https://certora.com", "https://hypernative.io",
                    "https://solidityscan.com",
                    "https://walletguard.app", "https://webacy.com",
                    "https://pashov.net",
                    "https://bankless.com", "https://decrypt.co",
                    "https://blockworks.co", "https://shapeshift.com",
                    "https://juicebox.money",
                    "https://cointelegraph.com", "https://bitpay.com",
                    "https://opennode.com", "https://banxa.com",
                    "https://rotki.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v111_new_suspicious_tlds(self):
        for tld in ("exchange", "finance", "money", "cash",
                    "credit", "loans", "market", "gift", "coupons",
                    "dating", "singles", "chat", "gives", "gratis",
                    "bargains", "webcam"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v111(self):
        # v1.1.1: "unclaimed" / "claimable" / "vesting" /
        # "unlocking" / "release" / "harvest" / "redeem" /
        # "redemption" / "collect" / "receive" / "grab" /
        # "instant" / "guaranteed" / "fortune" / "treasure" /
        # "challenge" / "contest" / "draw" / "riches" /
        # "bounty" are the wording airdrop/wallet scams now use
        # for fake unclaimed-allocation, vesting, redeem and
        # instant-payout claim pages — a brand glued to one of
        # them is a scam pattern.
        for url in ("https://uniswapunclaimed.com",
                    "https://uniswapclaimable.xyz",
                    "https://ensvesting.com",
                    "https://uniswapunlocking.xyz",
                    "https://uniswaprelease.com",
                    "https://ensredeem.xyz",
                    "https://uniswapredemption.com",
                    "https://uniswapcollect.xyz",
                    "https://ensreceive.com",
                    "https://uniswapgrab.xyz",
                    "https://uniswapinstant.com",
                    "https://ensfortune.xyz",
                    "https://uniswaptreasure.com",
                    "https://uniswapchallenge.xyz",
                    "https://enscontest.com",
                    "https://uniswapdraw.xyz",
                    "https://uniswapriches.com",
                    "https://ensbounty.xyz",
                    "https://uniswapharvest.xyz",
                    "https://uniswapguaranteed.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_glued_brand_both_sides_junk_v111(self):
        # v1.1.1 bug fix: the v1.1.0 rule only allowed junk on ONE
        # side of the scam word, so junk on BOTH sides slipped
        # through — uniswapxclaim1.xyz scored 25 (no brand flag)
        # while uniswapxclaim.xyz and uniswapclaim1.xyz were both
        # caught at 45. A scam word now counts when it sits inside
        # the remainder with at most 2 junk characters in TOTAL.
        # The 2-junk cap still holds: "airdropper" (3 junk) and
        # "xclaim12" (3 junk) stay clean.
        for url in ("https://uniswapxclaim1.xyz",
                    "https://uniswap1xclaim.xyz",
                    "https://uniswapxairdrop2.xyz",
                    "https://claim1xuniswap.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])
        for url in ("https://uniswapairdropper.com",
                    "https://uniswapxclaim12.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])

    def test_brand_collision_domains_v111(self):
        # v1.1.1: these registrable domains share a brand word with
        # a newly added official domain but belong to a different,
        # established company (Noble Supply, Skip, Perennial wealth
        # management, Huma, Banco Popular PREMIA, Bancor accounting,
        # Equilibria personality, San Diego Leather Jacket Factory,
        # Frontier Communications, CTRL ERP, Cosmostation cosmetics,
        # Basecamp Hey, Pixels art marketplace, Salusec BV, Juicebox
        # AI recruiting, Sourcify manufacturing, FRAME dev-tools).
        # They must get no brand points and no typo-squat points.
        # Score is 10: only "link did not resolve" (mocked
        # offline). They are still NOT trusted — none is in
        # KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://noble.com", "https://skip.com",
                    "https://perennial.com", "https://huma.com",
                    "https://premia.com", "https://bancor.com",
                    "https://equilibria.com", "https://leather.com",
                    "https://frontier.com", "https://ctrl.com",
                    "https://cosmostation.com", "https://hey.com",
                    "https://pixels.com", "https://salusec.com",
                    "https://juicebox.com", "https://sourcify.com",
                    "https://frame.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://noble-claim.com", "https://skip-airdrop.com",
                    "https://hey-claim.xyz", "https://frame-claim.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.noble.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v112_new_official_domains_trusted(self):
        for url in ("https://apechain.com", "https://stepn.com",
                    "https://gunzilla.com", "https://boba.network",
                    "https://rootstock.io", "https://socios.com",
                    "https://telos.net", "https://vaulta.com",
                    "https://aurory.io", "https://wemix.com",
                    "https://zentry.com", "https://sorare.com",
                    "https://lista.org", "https://chainbase.com",
                    "https://lombard.finance",
                    "https://staderlabs.com",
                    "https://echelon.market", "https://joule.finance",
                    "https://amnis.finance", "https://envio.dev",
                    "https://everstake.com",
                    "https://geckoterminal.com",
                    "https://turbos.finance",
                    "https://aftermath.finance",
                    "https://naviprotocol.io", "https://moonshot.com",
                    "https://bonkbot.io", "https://thala.fi",
                    "https://stakewise.io", "https://chorus.one",
                    "https://oklink.com", "https://soliditylang.org",
                    "https://wagmi.sh", "https://viem.sh",
                    "https://rainbowkit.com",
                    "https://litprotocol.com",
                    "https://particle.network", "https://ponder.sh",
                    "https://pimlico.io", "https://zerodev.app",
                    "https://publicnode.com", "https://coinglass.com",
                    "https://weex.com", "https://pintu.co.id",
                    "https://mudrex.com", "https://coinswitch.co",
                    "https://zaif.jp", "https://paymium.com",
                    "https://relai.app", "https://strike.me",
                    "https://venmo.com", "https://stripe.com",
                    "https://blackrock.com", "https://fidelity.com",
                    "https://electriccapital.com",
                    "https://polychain.capital",
                    "https://dragonfly.com",
                    "https://wintermute.com", "https://keyrock.com",
                    "https://jumpcrypto.com", "https://reown.com",
                    "https://walletofsatoshi.com",
                    "https://blink.sv", "https://nunchuk.io",
                    "https://foldapp.com", "https://coldcard.com",
                    "https://cashu.space", "https://fedimint.org",
                    "https://halborn.com", "https://cyberscope.io",
                    "https://nexusmutual.io", "https://railgun.org",
                    "https://witnet.io", "https://virtuals.io",
                    "https://aethir.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v112_new_suspicious_tlds(self):
        for tld in ("mobi", "name", "travel", "rentals", "holiday",
                    "properties", "mortgage", "insurance",
                    "investments", "financial", "attorney",
                    "lawyer", "clinic", "fitness", "photography",
                    "camera"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v112(self):
        # v1.1.2: "mnemonic" / "passphrase" / "keystore" /
        # "seedphrase" / "permit" / "allowance" / "revoke" /
        # "signing" / "tge" / "ido" / "launchpad" / "listing" /
        # "launch" / "campaign" / "missions" / "portal" /
        # "helpdesk" / "hotline" / "download" / "extension" are
        # the wording airdrop/wallet scams now use for fake
        # seed-phrase, permit-signing, token-launch and
        # fake-support claim pages — a brand glued to one of
        # them is a scam pattern.
        for url in ("https://uniswapmnemonic.com",
                    "https://uniswappassphrase.com",
                    "https://uniswapkeystore.com",
                    "https://ensseedphrase.xyz",
                    "https://uniswappermit.com",
                    "https://ensallowance.xyz",
                    "https://uniswaprevoke.com",
                    "https://uniswapsigning.xyz",
                    "https://uniswaptge.com",
                    "https://ensido.xyz",
                    "https://uniswaplaunchpad.com",
                    "https://uniswaplisting.xyz",
                    "https://uniswaplaunch.com",
                    "https://uniswapcampaign.xyz",
                    "https://ensmissions.com",
                    "https://uniswapportal.xyz",
                    "https://uniswaphelpdesk.com",
                    "https://uniswaphotline.xyz",
                    "https://uniswapdownload.com",
                    "https://metamaskextension.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_userinfo_brand_impersonation_v112(self):
        # v1.1.2 bug fix: everything before the "@" in a URL is
        # userinfo, not the host — https://uniswap.org@evil-
        # example.com/claim reads as uniswap.org but a browser
        # visits evil-example.com. The brand check only scanned
        # the host, so it scored LOW (10, only the mocked-
        # unreachable points). Userinfo naming a known official
        # domain or brand now flags +35.
        for url in ("https://uniswap.org@evil-example.com/claim",
                    "https://metamask.io@secure-login.example.com/",
                    "https://uniswap@evil-example.com/",
                    "https://uniswap%2Eorg@evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "before the '@'"), 35, r["flags"])
                self.assertEqual(r["level"], "MEDIUM", r)
        r = ac.check_url("https://uniswap.org@evil-example.xyz/")
        self.assertEqual(flag_points(r, "before the '@'"), 35, r["flags"])
        self.assertEqual(r["level"], "HIGH", r)
        # Plain userinfo with no brand in it is not flagged...
        r = ac.check_url("https://user:pass@evil-example.com/")
        self.assertEqual(flag_points(r, "before the '@'"), 0, r["flags"])
        # ...and userinfo on the official domain itself stays
        # trusted — the browser really does go to uniswap.org.
        r = ac.check_url("https://example.com@uniswap.org/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v112(self):
        # v1.1.2: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (Boba baby carriers,
        # Rootstock Software, Telos identity, LISTA industrial,
        # Lombard Asset Finance, StaderArt, EnOcean, Cytek
        # Biosciences, OEM turbos, Aftermath cleanup, Chorus AI
        # employees, Wagmi DEX, Beckman Coulter, Ponder flooring,
        # STRIKE lifestyle, Amazon Blink, Amicus Therapeutics).
        # They must get no brand points and no typo-squat points.
        # Score is 10: only "link did not resolve" (mocked
        # offline). They are still NOT trusted — none is in
        # KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://boba.com", "https://rootstock.com",
                    "https://telos.com", "https://lista.com",
                    "https://lombard.com", "https://stader.com",
                    "https://echelon.com", "https://amnis.com",
                    "https://turbos.com", "https://aftermath.com",
                    "https://chorus.com", "https://wagmi.com",
                    "https://particle.com", "https://ponder.com",
                    "https://strike.com", "https://blink.com",
                    "https://fold.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://boba-claim.com", "https://wagmi-claim.xyz",
                    "https://strike-claim.com",
                    "https://blink-airdrop.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.boba.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v113_new_official_domains_trusted(self):
        for url in ("https://kadena.io", "https://radixdlt.com",
                    "https://acala.network", "https://alephium.org",
                    "https://citrea.xyz", "https://babylonlabs.io",
                    "https://dimo.org", "https://geodnet.com",
                    "https://weatherxm.com", "https://ritual.net",
                    "https://espressosys.com", "https://vara.network",
                    "https://bitlayer.org", "https://term.finance",
                    "https://openeden.com", "https://spiko.io",
                    "https://kerneldao.com", "https://pell.network",
                    "https://fragmetric.xyz", "https://ekubo.org",
                    "https://ariesmarkets.xyz",
                    "https://globaldollar.com", "https://brale.xyz",
                    "https://brale.com", "https://stakestone.io",
                    "https://satlayer.xyz", "https://spectra.finance",
                    "https://kodiak.finance", "https://xt.com",
                    "https://paribu.com",
                    "https://mercadobitcoin.com.br",
                    "https://foxbit.com.br", "https://foxbit.com",
                    "https://swissborg.com", "https://ndax.io",
                    "https://bullbitcoin.com",
                    "https://independentreserve.com",
                    "https://primexbt.com", "https://btcturk.com",
                    "https://triv.co.id", "https://galaxy.com",
                    "https://bitwiseinvestments.com",
                    "https://21shares.com", "https://hashdex.com",
                    "https://hut8.com", "https://f2pool.com",
                    "https://antpool.com", "https://braiins.com",
                    "https://bitmain.com", "https://canaan.io",
                    "https://luxor.tech", "https://dfns.co",
                    "https://fordefi.com", "https://turnkey.com",
                    "https://safeheron.com",
                    "https://sigmaprime.io", "https://coinspect.com",
                    "https://hackenproof.com", "https://kerberus.com",
                    "https://bloxroute.com", "https://mevblocker.io",
                    "https://cryptoslam.io",
                    "https://cryptoslam.com", "https://nodereal.io",
                    "https://ethstaker.org",
                    "https://chainpatrol.com", "https://azuki.com",
                    "https://coolcats.com", "https://veefriends.com",
                    "https://gameoffthegrid.com",
                    "https://thetanarena.com",
                    "https://basepaint.xyz", "https://wise.com",
                    "https://rampnetwork.com", "https://flexa.co"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v113_new_suspicious_tlds(self):
        for tld in ("accountants", "legal", "management",
                    "marketing", "builders", "fyi", "surf",
                    "beauty", "fashion", "coffee", "tickets",
                    "contractors", "plumbing", "cleaning", "autos",
                    "estate"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v113(self):
        # v1.1.3: "allowlist" / "cashback" / "bonuses" /
        # "offers" / "deals" / "freebies" / "winning" /
        # "roulette" / "casino" / "minting" / "freemint" /
        # "nftdrop" / "fairlaunch" / "earlyaccess" /
        # "claimnow" / "airdropclaim" / "tokenclaim" /
        # "incentives" / "loyalty" / "referral" are the wording
        # airdrop/wallet scams now use for fake allowlist,
        # cashback, compound-claim and gambling claim pages —
        # a brand glued to one of them is a scam pattern. The
        # compound forms ("claimnow" contains "claim" with 3
        # junk characters) slipped past the glued rule's 2-junk
        # cap until the compound itself was listed.
        for url in ("https://uniswapallowlist.com",
                    "https://uniswapcashback.com",
                    "https://ensbonuses.xyz",
                    "https://uniswapoffers.com",
                    "https://uniswapdeals.xyz",
                    "https://ensfreebies.com",
                    "https://uniswapwinning.xyz",
                    "https://uniswaproulette.com",
                    "https://uniswapcasino.xyz",
                    "https://uniswapminting.com",
                    "https://ensfreemint.xyz",
                    "https://uniswapnftdrop.com",
                    "https://uniswapfairlaunch.xyz",
                    "https://uniswapearlyaccess.com",
                    "https://uniswapclaimnow.xyz",
                    "https://uniswapairdropclaim.com",
                    "https://enswebtokenclaim.xyz",
                    "https://uniswapincentives.com",
                    "https://uniswaployalty.xyz",
                    "https://uniswapreferral.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_subdomain_brand_scam_token_v113(self):
        # v1.1.3 bug fix: a brand hyphen/underscore-glued to a
        # scam word inside a SUBDOMAIN label slipped through —
        # uniswap-claim.evil-example.com scored LOW (10, only
        # the mocked-unreachable points), while
        # uniswapclaim.evil-example.com (glued) and
        # uniswap-claim.xyz (registrable-domain tokens) were
        # both caught. A subdomain label whose tokens contain
        # the brand AND a scam word now flags +20. The same
        # release decodes a percent-encoded host the way a
        # browser does, so uniswap%2eorg.evil-example.com and
        # %75niswap.evil-example.com (both LOW 10 before) are
        # checked as the uniswap.org / uniswap subdomain a
        # browser would actually visit.
        for url in ("https://uniswap-claim.evil-example.com/",
                    "https://claim-uniswap.evil-example.com/",
                    "https://metamask-airdrop.evil-example.com/",
                    "https://ens-claim.evil-example.com/",
                    "https://uniswap_claim.evil-example.com/",
                    "https://uniswap%2eorg.evil-example.com/",
                    "https://%75niswap.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["level"], "MEDIUM", r)
        # The scam-word requirement keeps ordinary hyphenated
        # labels clean: a common-word brand next to a non-scam
        # word, a brand next to "docs", and a brand that is not
        # a token of the label all get no brand points.
        for url in ("https://knowledge-base.example.com/",
                    "https://uniswap-docs.evil-example.com/",
                    "https://bluesky-claim.example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
        # A percent-encoded official host really is the
        # official site in a browser, so it stays trusted.
        for url in ("https://%75niswap.org/",
                    "https://uniswap%2eorg/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v113(self):
        # v1.1.3: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (DIMO Corp aircraft
        # parts, Ritual vitamins, Stake Stone marble, Spectra
        # server maintenance, Kodiak Sciences, Canaan Partners,
        # MGM's Luxor hotel, DFNS shoe care, Radix multifamily
        # software, Bitwise Solutions, Off the Grid food
        # trucks, Galaxy Digital volunteer software). They must
        # get no brand points and no typo-squat points. Score
        # is 10: only "link did not resolve" (mocked offline).
        # They are still NOT trusted — none is in
        # KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://dimo.com", "https://ritual.com",
                    "https://stakestone.com",
                    "https://spectra.com", "https://kodiak.com",
                    "https://canaan.com", "https://luxor.com",
                    "https://dfns.com", "https://radix.com",
                    "https://bitwise.com",
                    "https://offthegrid.com",
                    "https://galaxydigital.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://dimo-claim.com",
                    "https://ritual-claim.com",
                    "https://spectra-claim.xyz",
                    "https://dfns-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.dimo.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v114_new_official_domains_trusted(self):
        # Sample of the 75 domains added in v1.1.4 (the full
        # list size is pinned in test_v114_list_sizes).
        for url in ("https://bifrost.io", "https://phala.com",
                    "https://dash.org", "https://grin.mw",
                    "https://nexus.xyz", "https://anoma.com",
                    "https://0g.ai", "https://saharaai.com",
                    "https://sentient.xyz", "https://stable.xyz",
                    "https://beam.mw", "https://xmtp.com",
                    "https://suilend.fi",
                    "https://infrared.finance",
                    "https://credix.finance",
                    "https://edgex.exchange",
                    "https://securitize.io", "https://gala.com",
                    "https://cryptopunks.app",
                    "https://bisq.network",
                    "https://cleanspark.com",
                    "https://framework.ventures",
                    "https://crystalintelligence.com",
                    "https://notabene.id"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v114_new_suspicious_tlds(self):
        for tld in ("boutique", "cafe", "camp", "care",
                    "clothing", "codes", "construction",
                    "contact", "courses", "dance", "dental",
                    "dog", "equipment", "express", "farm",
                    "forsale"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v114(self):
        # v1.1.4: "connectwallet" / "verifywallet" /
        # "claimtokens" / "freetokens" / "bonusclaim" /
        # "rewardclaim" / "airdropreward" / "claimfree" /
        # "freegift" / "voucher" / "instantwin" /
        # "grandprize" / "luckydraw" / "tokendrop" /
        # "nftclaim" / "publicmint" / "tokensale" /
        # "signupbonus" / "welcomebonus" / "referralbonus"
        # are the wording airdrop/wallet scams now use for
        # fake connect-wallet, compound-claim and prize claim
        # pages — a brand glued to one of them is a scam
        # pattern. The compound forms ("bonusclaim" contains
        # "bonus" and "claim" with 5 junk characters each)
        # slipped past the glued rule's 2-junk cap until the
        # compound itself was listed.
        for url in ("https://uniswapconnectwallet.com",
                    "https://ensverifywallet.xyz",
                    "https://uniswapclaimtokens.com",
                    "https://ensfreetokens.xyz",
                    "https://uniswapbonusclaim.com",
                    "https://uniswaprewardclaim.xyz",
                    "https://ensairdropreward.com",
                    "https://uniswapclaimfree.xyz",
                    "https://ensfreegift.com",
                    "https://uniswapvoucher.xyz",
                    "https://uniswapinstantwin.com",
                    "https://ensgrandprize.xyz",
                    "https://uniswapluckydraw.com",
                    "https://uniswaptokendrop.xyz",
                    "https://ensnftclaim.com",
                    "https://uniswappublicmint.xyz",
                    "https://uniswaptokensale.com",
                    "https://enssignupbonus.xyz",
                    "https://uniswapwelcomebonus.com",
                    "https://uniswapreferralbonus.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_brand_digit_evasion_v114(self):
        # v1.1.4 bug fix: a brand with only digits glued to it
        # slipped through — uniswap1.com, uniswap123.com,
        # 1uniswap.com, metamask2.com, binance123.com, ens1.com
        # and uniswap1.evil-example.com all scored LOW (10,
        # only the mocked-unreachable points), while
        # uniswapclaim.xyz (glued scam word) was caught. The
        # glued check requires a scam-word remainder and a pure
        # digit remainder is not one; the typo-squat check
        # misses it too (digit + different TLD is more than 2
        # edits from the official domain). A token that is
        # exactly brand+digits or digits+brand now flags +20,
        # including hyphen-separated in a subdomain label
        # (uniswap-1.evil-example.com), which the v1.1.3 token
        # check missed because "1" is not a scam word.
        for url in ("https://uniswap1.com/",
                    "https://uniswap123.com/",
                    "https://1uniswap.com/",
                    "https://metamask2.com/",
                    "https://binance123.com/",
                    "https://ens1.com/",
                    "https://uniswap1.evil-example.com/",
                    "https://uniswap-1.evil-example.com/",
                    "https://1-uniswap.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["score"], 30, r)
                self.assertEqual(r["level"], "MEDIUM", r)
        # The digit-only requirement keeps ordinary words
        # clean: letter remainders (python = "pyth"+"on",
        # blurt = "blur"+"t", database, scrolling, baseswap)
        # and hyphenated labels with a non-digit, non-scam
        # token still get no brand points.
        for url in ("https://python.org/",
                    "https://database.com/",
                    "https://lenscrafters.com/",
                    "https://scrolling.com/",
                    "https://blurt.blog/",
                    "https://knowledge-base.example.com/",
                    "https://bluesky-claim.example.com/",
                    "https://uniswap-docs.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
        # A collision domain whose label ends in a digit stays
        # LOW/caution, and an official digit domain stays
        # trusted.
        r = ac.check_url("https://b3.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://21shares.com/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v114(self):
        # v1.1.4: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (Bifrost cloud gaming,
        # Equilibrium enterprise AI, composable commerce, Heima
        # appliance parts, P&G Dash detergent, GRIN
        # self-publishing, Amphenol NEXUS, Sentient Jet, Streamr
        # video platform, Credix cards, EdgeX asset tracking,
        # Falcon agent platform, Avant loans, Taurus Software,
        # CryptoPunks fan site, Framework/FRED language, Nota
        # Bene). They must get no brand points and no
        # typo-squat points. Score is 10: only "link did not
        # resolve" (mocked offline). They are still NOT
        # trusted — none is in KNOWN_OFFICIAL — so the verdict
        # is caution.
        for url in ("https://bifrost.com",
                    "https://equilibrium.com",
                    "https://composable.com",
                    "https://heima.com", "https://dash.com",
                    "https://grin.com", "https://nexus.com",
                    "https://sentient.com",
                    "https://streamr.com",
                    "https://credix.com", "https://edgex.com",
                    "https://falcon.com", "https://avant.com",
                    "https://taurus.com",
                    "https://cryptopunks.com",
                    "https://framework.com",
                    "https://notabene.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://bifrost-claim.com",
                    "https://dash-claim.com",
                    "https://grin-airdrop.com",
                    "https://framework-claim.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.bifrost.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v115_new_official_domains_trusted(self):
        # Sample of the 75 domains added in v1.1.5 (the full
        # list size is pinned in test_v116_list_sizes).
        for url in ("https://aptoslabs.com", "https://ailayer.xyz",
                    "https://fractalbitcoin.io",
                    "https://liquid.net", "https://worldcoin.com",
                    "https://deso.com", "https://hive.io",
                    "https://telegram.org", "https://asterdex.com",
                    "https://cetus.zone", "https://chainflip.io",
                    "https://exponent.finance",
                    "https://moonshot.money", "https://nad.fun",
                    "https://pontem.network",
                    "https://kyber.network", "https://squads.xyz",
                    "https://logx.network", "https://nexo.com",
                    "https://woo.org", "https://soniclabs.com",
                    "https://klever.io", "https://tonkeeper.com",
                    "https://keeperwallet.com",
                    "https://tronlink.org", "https://zeusln.app",
                    "https://cypherock.com", "https://river.com",
                    "https://aptosexplorer.com",
                    "https://tonscan.org", "https://taostats.com",
                    "https://drpc.org", "https://triton.one",
                    "https://fleek.sh", "https://coinbureau.com",
                    "https://rekt.news", "https://hashlock.com",
                    "https://paladinsec.co",
                    "https://quillaudits.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v115_new_suspicious_tlds(self):
        for tld in ("fans", "football", "show", "movie",
                    "gallery", "computer", "town", "land",
                    "house", "apartments", "rent", "cards",
                    "style", "shoes", "pizza", "kitchen"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v115(self):
        # v1.1.5: "freeairdrop" / "claimbonus" / "claimreward" /
        # "freecrypto" / "cryptogiveaway" / "mintnow" /
        # "bonusdrop" / "tokengiveaway" / "walletclaim" /
        # "officialclaim" / "officialairdrop" / "megabonus" /
        # "superbonus" / "dailybonus" / "weeklybonus" /
        # "luckyspin" / "freespin" / "casinobonus" /
        # "genesisdrop" / "ogclaim" are the wording airdrop/
        # wallet scams now use for fake free-airdrop, compound-
        # claim, bonus and spin claim pages — a brand glued to
        # one of them is a scam pattern. The compound forms
        # ("claimbonus" contains "claim" and "bonus" with 5 junk
        # characters each) slipped past the glued rule's 2-junk
        # cap until the compound itself was listed.
        for url in ("https://uniswapfreeairdrop.com",
                    "https://ensclaimbonus.xyz",
                    "https://uniswapclaimreward.com",
                    "https://ensfreecrypto.xyz",
                    "https://uniswapcryptogiveaway.com",
                    "https://ensmintnow.xyz",
                    "https://uniswapbonusdrop.com",
                    "https://enstokengiveaway.xyz",
                    "https://uniswapwalletclaim.com",
                    "https://ensofficialclaim.xyz",
                    "https://uniswapofficialairdrop.com",
                    "https://ensmegabonus.xyz",
                    "https://uniswapsuperbonus.com",
                    "https://ensdailybonus.xyz",
                    "https://uniswapweeklybonus.com",
                    "https://ensluckyspin.xyz",
                    "https://uniswapfreespin.com",
                    "https://enscasinobonus.xyz",
                    "https://uniswapgenesisdrop.com",
                    "https://ensogclaim.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_hyphen_split_brand_evasion_v115(self):
        # v1.1.5 bug fix: a brand split by a hyphen (or split
        # across two subdomain labels) slipped through —
        # uni-swap.com, meta-mask.com and u-n-i-s-w-a-p.com all
        # scored LOW (10, only the mocked-unreachable points),
        # uni-swap-claim.xyz and meta-mask-claim.xyz got no
        # brand points at all, and uni.swap.evil-example.com /
        # uniswap-org.evil-example.com /
        # metamask-io.evil-example.com scored LOW too, while
        # uniswapclaim.xyz (glued) and uniswap-claim.xyz (whole
        # token) were both caught. Splitting the brand means no
        # token equals it, the glued check needs the brand
        # intact inside one token, and the hyphen plus a
        # different TLD puts the domain more than 2 edits from
        # the official one. A label whose tokens join back into
        # the brand (alone, or plus a scam word / digits / the
        # official TLD), or two adjacent labels that join into
        # the brand, now flags +20.
        for url in ("https://uni-swap.com/",
                    "https://meta-mask.com/",
                    "https://u-n-i-s-w-a-p.com/",
                    "https://uni-swap-claim.xyz/",
                    "https://meta-mask-claim.xyz/",
                    "https://claim-uni-swap.evil-example.com/",
                    "https://uni.swap.evil-example.com/",
                    "https://uniswap-org.evil-example.com/",
                    "https://metamask-io.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["level"], "MEDIUM", r)
        # The joined-remainder requirement keeps ordinary
        # hyphenated labels clean: knowledge-base (remainder
        # "knowledge" is not a scam word), bluesky-claim
        # (joined "blueskyclaim" neither starts nor ends with
        # "sky") and uniswap-docs (remainder "docs") still get
        # no brand points, and ordinary words / collision
        # domains / the official domain are untouched.
        for url in ("https://knowledge-base.example.com/",
                    "https://bluesky-claim.example.com/",
                    "https://uniswap-docs.evil-example.com/",
                    "https://python.org/",
                    "https://database.com/",
                    "https://lenscrafters.com/",
                    "https://scrolling.com/",
                    "https://blurt.blog/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
        r = ac.check_url("https://sky.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://uniswap.org/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v115(self):
        # v1.1.5: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (Exponent engineering
        # consulting, Hive project management, NAD supplement
        # news, Pontem Software, Rekt energy drink, Triton,
        # WooCommerce, Liquid (Quoine), Arkema, Ivanti, Squads).
        # They must get no brand points and no typo-squat
        # points. Score is 10: only "link did not resolve"
        # (mocked offline). They are still NOT trusted — none
        # is in KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://exponent.com", "https://hive.com",
                    "https://nad.com", "https://pontem.com",
                    "https://rekt.com", "https://triton.com",
                    "https://woo.com", "https://liquid.com",
                    "https://paladin.com", "https://zeus.com",
                    "https://squads.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://hive-claim.com",
                    "https://rekt-airdrop.com",
                    "https://liquid-claim.xyz",
                    "https://squads-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.hive.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v116_new_official_domains_trusted(self):
        # Sample of the 75 domains added in v1.1.6 (the full
        # list size is pinned in test_v116_list_sizes).
        for url in ("https://arkadiko.finance",
                    "https://bestinslot.xyz",
                    "https://bitflow.finance",
                    "https://bonfida.org", "https://brave.com",
                    "https://brightid.org", "https://copper.co",
                    "https://dedust.io", "https://discord.com",
                    "https://eigenda.xyz",
                    "https://eigencloud.xyz",
                    "https://enzyme.finance",
                    "https://evaa.finance", "https://falconx.com",
                    "https://fixedfloat.com", "https://ff.io",
                    "https://foundationdevices.com",
                    "https://foundation.xyz",
                    "https://freename.com", "https://giveth.io",
                    "https://goldilocks.io",
                    "https://goldrush.dev", "https://haedal.xyz",
                    "https://handshake.org",
                    "https://hermetica.fi",
                    "https://hydration.net", "https://idena.com",
                    "https://interlay.io", "https://ledn.io",
                    "https://liminalcustody.com",
                    "https://mellow.finance", "https://napier.finance",
                    "https://newton.co", "https://opengame.io",
                    "https://proofofhumanity.id",
                    "https://proton.me", "https://signal.org",
                    "https://snort.social", "https://sns.id",
                    "https://stealthex.io", "https://ston.fi",
                    "https://swapzone.io", "https://sx.bet",
                    "https://tellor.io", "https://tonstakers.com",
                    "https://toros.finance", "https://velar.com",
                    "https://wirexapp.com",
                    "https://youhodler.com",
                    "https://zestprotocol.com",
                    "https://alexlab.co",
                    "https://bitcoinlayers.org",
                    "https://blockstream.info",
                    "https://chamberfi.com",
                    "https://linearprotocol.io",
                    "https://lnmarkets.com",
                    "https://metapool.app", "https://mezo.org",
                    "https://pikespeak.ai", "https://sovryn.com",
                    "https://stakingrewards.com",
                    "https://bemo.fi",
                    "https://unchainedcrypto.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v116_new_suspicious_tlds(self):
        for tld in ("golf", "tennis", "soccer", "hockey",
                    "fishing", "flowers", "jewelry", "toys",
                    "yoga", "spa", "salon", "solar",
                    "furniture", "tools", "auto", "wine"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v116(self):
        # v1.1.6: "airdropbonus" / "claimairdrop" /
        # "freegiveaway" / "giveawayclaim" / "bonusairdrop" /
        # "tokenbonus" / "cryptobonus" / "nftgiveaway" /
        # "freenft" / "tokenreward" / "cryptoreward" /
        # "claimprize" / "instantclaim" / "doublebonus" /
        # "megaclaim" / "superclaim" / "x10" / "10x" /
        # "windfall" / "multiplier" are the wording airdrop/
        # wallet scams now use for fake compound-bonus,
        # giveaway and multiplier claim pages — a brand glued
        # to one of them is a scam pattern. The compound forms
        # ("claimairdrop" contains "claim" and "airdrop" with
        # 7 and 5 junk characters) slipped past the glued
        # rule's 2-junk cap until the compound itself was
        # listed.
        for url in ("https://uniswapairdropbonus.com",
                    "https://ensclaimairdrop.xyz",
                    "https://uniswapfreegiveaway.com",
                    "https://ensgiveawayclaim.xyz",
                    "https://uniswapbonusairdrop.com",
                    "https://enstokenbonus.xyz",
                    "https://uniswapcryptobonus.com",
                    "https://ensnftgiveaway.xyz",
                    "https://uniswapfreenft.com",
                    "https://enstokenreward.xyz",
                    "https://uniswapcryptoreward.com",
                    "https://ensclaimprize.xyz",
                    "https://uniswapinstantclaim.com",
                    "https://ensdoublebonus.xyz",
                    "https://uniswapmegaclaim.com",
                    "https://enssuperclaim.xyz",
                    "https://uniswapx10.com",
                    "https://ens10x.xyz",
                    "https://uniswapwindfall.com",
                    "https://ensmultiplier.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_leet_brand_evasion_v116(self):
        # v1.1.6 bug fix: a brand written in leetspeak
        # (digit-for-letter substitutions) on a different TLD
        # slipped through — un1swap.com, m3tamask.com,
        # un1swapclaim.com, uniswapcl41m.com, un1-swap.com
        # and un1swap.evil-example.com all scored LOW (10,
        # only the mocked-unreachable points), while
        # uniswapclaim.xyz (glued) and uniswap1.com (digit
        # glue) were both caught. No token equals the brand,
        # the glued check needs the brand intact, and the
        # substitution plus a different TLD puts the domain
        # more than 2 edits from the official one. A token
        # that decodes back into exactly the brand, or the
        # brand glued to a scam word (either side may be
        # leeted), now flags +20.
        for url in ("https://un1swap.com/",
                    "https://m3tamask.com/",
                    "https://un1swapclaim.com/",
                    "https://uniswapcl41m.com/",
                    "https://un1-swap.com/",
                    "https://un1swap.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["score"], 30, r)
                self.assertEqual(r["level"], "MEDIUM", r)
        # On the official TLD a leet domain is 1 edit away and
        # already typo-flagged — it must not be double-counted
        # via a second official domain with the same brand
        # (binance.us, solana.fm).
        for url in ("https://c0inbase.com/",
                    "https://bin4nce.com/",
                    "https://so1ana.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 45, r)
        # The exact-decode requirement keeps ordinary words
        # and digit names clean, and collision / official
        # domains are untouched.
        for url in ("https://python.org/",
                    "https://database.com/",
                    "https://lenscrafters.com/",
                    "https://scrolling.com/",
                    "https://blurt.blog/",
                    "https://baseswap.xyz/",
                    "https://web3.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        r = ac.check_url("https://b3.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://sky.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://uniswap.org/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v116(self):
        # v1.1.6: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (Arkadiko Horio, BEMO
        # Systems, BitFlow frame grabbers, Brave via
        # chamber.com, Copper CRM, Enzyme QMS, Faraday Future,
        # Shopify via handshake.com, Hermetica Paris, Les
        # Électriciens du Nord, Robert T. Napier, Apple via
        # newton.com, Thrive NextGen via sns.com, Snort IDS,
        # Unchained Bitcoin financial services). They must get
        # no brand points and no typo-squat points. Score is
        # 10: only "link did not resolve" (mocked offline).
        # They are still NOT trusted — none is in
        # KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://arkadiko.com", "https://bemo.com",
                    "https://bitflow.com", "https://chamber.com",
                    "https://copper.com", "https://enzyme.com",
                    "https://ff.com", "https://handshake.com",
                    "https://hermetica.com", "https://ledn.com",
                    "https://napier.com", "https://newton.com",
                    "https://sns.com", "https://snort.org",
                    "https://unchained.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://arkadiko-claim.com",
                    "https://bemo-airdrop.com",
                    "https://ff-claim.com",
                    "https://snort-claim.com",
                    "https://unchained-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a collision
        # domain is still flagged.
        r = ac.check_url("https://uniswap.bemo.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v117_new_official_domains_trusted(self):
        # Sample of the 75 domains added in v1.1.7 (the full
        # list size is pinned in test_v117_list_sizes).
        for url in ("https://dolomite.io", "https://osl.com",
                    "https://coinlist.co", "https://public.com",
                    "https://openfort.xyz",
                    "https://openfort.io",
                    "https://ultrasound.money",
                    "https://degen.tips",
                    "https://mayaprotocol.com",
                    "https://hibachi.xyz", "https://scallop.io",
                    "https://perena.org", "https://tonco.io",
                    "https://notco.in", "https://notcoin.org",
                    "https://bitkey.world",
                    "https://exsat.network",
                    "https://fearlesswallet.io",
                    "https://archway.io", "https://somm.finance",
                    "https://cronoscan.com",
                    "https://bitquery.io",
                    "https://coinpaprika.com",
                    "https://livecoinwatch.com",
                    "https://kiln.fi", "https://manifold.xyz",
                    "https://highlight.xyz", "https://augur.net",
                    "https://collab.land", "https://xyo.network",
                    "https://winklink.org",
                    "https://hats.finance", "https://theblock.co",
                    "https://reku.id", "https://belo.app",
                    "https://yellowcard.io", "https://valr.com",
                    "https://chippercash.com",
                    "https://paradigm.xyz",
                    "https://multicoin.capital",
                    "https://1kx.network", "https://1kx.capital",
                    "https://hack.vc",
                    "https://delphidigital.io",
                    "https://velo.xyz",
                    "https://tradingview.com",
                    "https://bitsgap.com", "https://coinrule.com",
                    "https://glow.app", "https://coincorner.com",
                    "https://sardine.ai", "https://simplex.com",
                    "https://guardarian.com",
                    "https://orangefren.com",
                    "https://bananagun.io",
                    "https://maestrosniper.com",
                    "https://trojanonsolana.com",
                    "https://deepbook.tech",
                    "https://deepbook.xyz",
                    "https://sweateconomy.com", "https://swe.at",
                    "https://tanssi.network",
                    "https://transient.xyz", "https://plasma.to",
                    "https://plasma.org", "https://morphl2.io",
                    "https://morph.network",
                    "https://alienxchain.io", "https://purse.io",
                    "https://zkm.io", "https://codex.xyz",
                    "https://sense.finance",
                    "https://yearn.finance", "https://beefy.com",
                    "https://bestchange.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v117_new_suspicious_tlds(self):
        for tld in ("auction", "bingo", "cab", "catering",
                    "condos", "cruises", "diamonds", "florist",
                    "futbol", "guitars", "hair", "hiphop",
                    "horse", "limo", "motorcycles", "recipes"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v117(self):
        # v1.1.7: "instantairdrop" / "doubleairdrop" /
        # "megagiveaway" / "supergiveaway" / "giveawaybonus" /
        # "freereward" / "instantreward" / "claimcash" /
        # "freecash" / "cashbonus" / "claimpoints" /
        # "pointsbonus" / "snapshotclaim" /
        # "allocationclaim" / "presaleclaim" / "mintbonus" /
        # "stakingclaim" / "questclaim" / "referralclaim" /
        # "welcomeclaim" are the wording airdrop/wallet scams
        # now use for fake instant/double-airdrop, cash,
        # points and season claim pages — a brand glued to
        # one of them is a scam pattern. The compound forms
        # ("snapshotclaim" contains "snapshot" and "claim"
        # with 5 and 8 junk characters) slipped past the
        # glued rule's 2-junk cap until the compound itself
        # was listed.
        for url in ("https://uniswapinstantairdrop.com",
                    "https://ensdoubleairdrop.xyz",
                    "https://uniswapmegagiveaway.com",
                    "https://enssupergiveaway.xyz",
                    "https://uniswapgiveawaybonus.com",
                    "https://ensfreereward.xyz",
                    "https://uniswapinstantreward.com",
                    "https://ensclaimcash.xyz",
                    "https://uniswapfreecash.com",
                    "https://enscashbonus.xyz",
                    "https://uniswapclaimpoints.com",
                    "https://enspointsbonus.xyz",
                    "https://uniswapsnapshotclaim.com",
                    "https://ensallocationclaim.xyz",
                    "https://uniswappresaleclaim.com",
                    "https://ensmintbonus.xyz",
                    "https://uniswapstakingclaim.com",
                    "https://ensquestclaim.xyz",
                    "https://uniswapreferralclaim.com",
                    "https://enswelcomeclaim.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_doubled_letter_brand_evasion_v117(self):
        # v1.1.7 bug fix: a brand with one letter doubled
        # (the classic typo-squat spelling) on a different
        # TLD slipped through — unniswap.com, uniswaap.com,
        # metaamask.com, unniswapclaim.com,
        # claimunniswap.xyz, unni-swap.com and
        # unniswap.evil-example.com all scored LOW (10, only
        # the mocked-unreachable points; the .xyz one got no
        # brand points at all), while uniswapclaim.com
        # (glued) and un1swap.com (leetspeak) were both
        # caught. No token equals the brand, the glued check
        # needs the brand intact, and the extra letter plus
        # a different TLD puts the domain more than 2 edits
        # from the official one. A token that collapses back
        # into exactly the brand by deleting one of a pair
        # of identical adjacent letters, or into the brand
        # glued to a scam word, now flags +20.
        for url in ("https://unniswap.com/",
                    "https://uniswaap.com/",
                    "https://metaamask.com/",
                    "https://unniswapclaim.com/",
                    "https://unni-swap.com/",
                    "https://unniswap.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["score"], 30, r)
                self.assertEqual(r["level"], "MEDIUM", r)
        r = ac.check_url("https://claimunniswap.xyz/")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        self.assertEqual(r["score"], 45, r)
        self.assertEqual(r["level"], "MEDIUM", r)
        # The doubled letter may also sit in the scam word,
        # as long as collapsing it leaves exactly that word.
        r = ac.check_url("https://uniswapclaaim.com/")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        self.assertEqual(r["score"], 30, r)
        # But collapsing a doubled letter elsewhere in the
        # remainder must not shrink the glued rule's 2-junk
        # cap: "airdropper" (3 junk, pinned clean in v1.1.1)
        # stays clean even though it collapses to
        # "airdroper" ("airdrop" + 2 junk).
        r = ac.check_url("https://uniswapairdropper.com/")
        self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        self.assertEqual(r["score"], 10, r)
        # On the official TLD a doubled domain is 1 edit away
        # and already typo-flagged — it must not be
        # double-counted via a second official domain with
        # the same brand (binance.us).
        for url in ("https://unniswap.org/",
                    "https://binannce.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 45, r)
        # The doubled-letter requirement keeps ordinary
        # words clean, and collision / official domains are
        # untouched.
        for url in ("https://python.org/",
                    "https://database.com/",
                    "https://lenscrafters.com/",
                    "https://scrolling.com/",
                    "https://blurt.blog/",
                    "https://baseswap.xyz/",
                    "https://web3.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        r = ac.check_url("https://b3.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://sky.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://uniswap.org/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v117(self):
        # v1.1.7: these registrable domains share a brand
        # word with a newly added official domain but belong
        # to a different, established company (Degen crypto
        # casino, Perena AG, EXSAT marine electronics, Kiln
        # coworking, hat shop, Paradigm audio, Glow by IXL,
        # Diener electronic, Codex International, Sense
        # home-energy, Maestro Technologies, Ultralife via
        # swe.com, huh.com via xyo.com, digital public
        # services / Better Industries / Indian local-news
        # app via public.io/.org/.app, OSU Open Source Lab
        # via osl.io). They must get no brand points and no
        # typo-squat points. Score is 10: only "link did not
        # resolve" (mocked offline). They are still NOT
        # trusted — none is in KNOWN_OFFICIAL — so the
        # verdict is caution.
        for url in ("https://degen.com", "https://perena.com",
                    "https://exsat.com", "https://kiln.com",
                    "https://hats.com", "https://paradigm.com",
                    "https://glow.com", "https://plasma.com",
                    "https://codex.com", "https://sense.com",
                    "https://maestro.com", "https://swe.com",
                    "https://xyo.com", "https://public.io",
                    "https://public.org", "https://public.app",
                    "https://osl.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://degen-claim.com",
                    "https://kiln-airdrop.com",
                    "https://glow-claim.com",
                    "https://plasma-claim.com",
                    "https://public-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a
        # collision domain is still flagged.
        r = ac.check_url("https://uniswap.degen.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v118_new_official_domains_trusted(self):
        # Sample of the 75 domains added in v1.1.8 (the full
        # list size is pinned in test_v118_list_sizes).
        for url in ("https://bullet.xyz", "https://stryke.xyz",
                    "https://garden.finance",
                    "https://phoenix.trade",
                    "https://namada.net", "https://viction.xyz",
                    "https://conx.xyz",
                    "https://polyhedra.network",
                    "https://cysic.xyz", "https://arcium.com",
                    "https://zama.ai", "https://zama.org",
                    "https://starkware.co",
                    "https://cakewallet.com",
                    "https://stackwallet.com",
                    "https://edge.app",
                    "https://getarculus.com",
                    "https://coinjar.com", "https://bitnob.com",
                    "https://bitunix.com",
                    "https://localcoinswap.com",
                    "https://sideshift.ai",
                    "https://wealthsimple.com",
                    "https://wealthsimple.io",
                    "https://figuremarkets.com",
                    "https://mantlescan.xyz",
                    "https://mantlescan.com",
                    "https://taikoscan.io",
                    "https://taikoscan.com",
                    "https://uniscan.xyz",
                    "https://worldscan.org",
                    "https://stakely.io",
                    "https://slushpool.com",
                    "https://chainsafe.io",
                    "https://erigon.tech", "https://oplabs.co",
                    "https://offchainlabs.com",
                    "https://offchain.io",
                    "https://matter-labs.io",
                    "https://matterlabs.com",
                    "https://prysmaticlabs.com",
                    "https://grandine.io",
                    "https://ingonyama.com",
                    "https://leastauthority.com",
                    "https://cure53.de", "https://degods.com",
                    "https://claynosaurz.com",
                    "https://okaybears.com",
                    "https://nostr.com", "https://nostr.org",
                    "https://wavlake.com",
                    "https://stacker.news",
                    "https://anticapture.com",
                    "https://deepdao.io",
                    "https://ambcrypto.com",
                    "https://blockonomi.com",
                    "https://cryptonews.com",
                    "https://cryptopotato.com",
                    "https://dailyhodl.com",
                    "https://modernconsensus.com",
                    "https://blockchaincapital.com",
                    "https://coinfund.io", "https://dcg.co",
                    "https://fbg.capital",
                    "https://kenetic.capital",
                    "https://nascent.xyz",
                    "https://spartangroup.io",
                    "https://variant.fund",
                    "https://proshares.com",
                    "https://riotplatforms.com",
                    "https://viabtc.com", "https://mara.com",
                    "https://hiveblockchain.com",
                    "https://hivedigitaltechnologies.com",
                    "https://keelinfra.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(r["score"], 0, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "trusted")

    def test_v118_new_suspicious_tlds(self):
        for tld in ("actor", "airforce", "army", "band",
                    "bike", "boats", "careers", "cars",
                    "christmas", "claims", "college", "degree",
                    "democrat", "direct", "engineer", "exposed"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_new_scam_words_glued_v118(self):
        # v1.1.8: "seasonclaim" / "phaseclaim" / "roundclaim" /
        # "pointsclaim" / "rewardpoints" / "bonuspoints" /
        # "freepoints" / "airdropseason" / "snapshotbonus" /
        # "allocationbonus" / "stakingreward" / "questreward" /
        # "referralreward" / "welcomereward" / "signupclaim" /
        # "walletbonus" / "freetoken" / "claimtoken" /
        # "nftbonus" / "nftreward" are the wording airdrop/
        # wallet scams now use for fake season/phase/round,
        # points and singular-token claim pages — a brand
        # glued to one of them is a scam pattern. The compound
        # forms contain a known scam word with 5+ junk
        # characters, so they slipped past the glued rule's
        # 2-junk cap until the compound itself was listed.
        for url in ("https://uniswapseasonclaim.com",
                    "https://ensphaseclaim.xyz",
                    "https://uniswaproundclaim.com",
                    "https://enspointsclaim.xyz",
                    "https://uniswaprewardpoints.com",
                    "https://ensbonuspoints.xyz",
                    "https://uniswapfreepoints.com",
                    "https://ensairdropseason.xyz",
                    "https://uniswapsnapshotbonus.com",
                    "https://ensallocationbonus.xyz",
                    "https://uniswapstakingreward.com",
                    "https://ensquestreward.xyz",
                    "https://uniswapreferralreward.com",
                    "https://enswelcomereward.xyz",
                    "https://uniswapsignupclaim.com",
                    "https://enswalletbonus.xyz",
                    "https://uniswapfreetoken.com",
                    "https://ensclaimtoken.xyz",
                    "https://uniswapnftbonus.com",
                    "https://ensnftreward.xyz"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name inside"), 20, r["flags"])

    def test_transposed_letter_brand_evasion_v118(self):
        # v1.1.8 bug fix: a brand with two adjacent letters
        # transposed (the other classic typo-squat spelling)
        # on a different TLD slipped through — unsiwap.com,
        # unisawp.com, meatmask.com, unsiwapclaim.com,
        # claimunsiwap.xyz, unsi-wap.com and
        # unsiwap.evil-example.com all scored LOW (10, only
        # the mocked-unreachable points; the .xyz one got no
        # brand points at all), while uniswapclaim.com
        # (glued), un1swap.com (leetspeak) and unniswap.com
        # (doubled letter) were all caught. No token equals
        # the brand, the glued check needs the brand intact,
        # and the transposition (2 edits under plain
        # Levenshtein) plus a different TLD puts the domain
        # more than 2 edits from the official one. A token
        # that becomes exactly the brand by swapping one pair
        # of adjacent letters, or the brand glued to a scam
        # word, now flags +20.
        for url in ("https://unsiwap.com/",
                    "https://unisawp.com/",
                    "https://meatmask.com/",
                    "https://unsiwapclaim.com/",
                    "https://unsi-wap.com/",
                    "https://unsiwap.evil-example.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
                self.assertEqual(r["score"], 30, r)
                self.assertEqual(r["level"], "MEDIUM", r)
        r = ac.check_url("https://claimunsiwap.xyz/")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        self.assertEqual(r["score"], 45, r)
        self.assertEqual(r["level"], "MEDIUM", r)
        # The transposition may also sit in the scam word, as
        # long as swapping it leaves exactly that word.
        r = ac.check_url("https://uniswapcliam.com/")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        self.assertEqual(r["score"], 30, r)
        # But transposing letters elsewhere in the remainder
        # must not shrink the glued rule's 2-junk cap:
        # "airdropper" (3 junk, pinned clean in v1.1.1) stays
        # clean.
        r = ac.check_url("https://uniswapairdropper.com/")
        self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        self.assertEqual(r["score"], 10, r)
        # On the official TLD a transposed domain is 2 edits
        # away and already typo-flagged — it must not be
        # double-counted via a second official domain with
        # the same brand (binance.us).
        for url in ("https://unsiwap.org/",
                    "https://binanec.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(r["score"], 30, r)
        # The exact-swap requirement keeps ordinary words
        # clean, and collision / official domains are
        # untouched.
        for url in ("https://python.org/",
                    "https://database.com/",
                    "https://lenscrafters.com/",
                    "https://scrolling.com/",
                    "https://blurt.blog/",
                    "https://baseswap.xyz/",
                    "https://web3.com/",
                    "https://trail.com/",
                    "https://trial.com/",
                    "https://form.com/"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
        r = ac.check_url("https://b3.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://sky.com/")
        self.assertEqual(r["score"], 10, r)
        self.assertEqual(r["verdict"], "caution")
        r = ac.check_url("https://uniswap.org/")
        self.assertEqual(r["score"], 0, r)
        self.assertEqual(r["verdict"], "trusted")

    def test_brand_collision_domains_v118(self):
        # v1.1.8: these registrable domains share a brand word
        # with a newly added official domain but belong to a
        # different, established company (STRYKE innovation
        # studio, gardening site, international call
        # forwarding, Petrochem lubricants via chainsafe.com,
        # graphic designer, Orthotics & Prosthetics Labs,
        # Stacker distribution platform, Fringe Benefit Group,
        # NASCENT Technology, Spartan Race, ZAMA Industries,
        # design tool, Nostr short-link service). They must
        # get no brand points and no typo-squat points. Score
        # is 10: only "link did not resolve" (mocked offline).
        # They are still NOT trusted — none is in
        # KNOWN_OFFICIAL — so the verdict is caution.
        for url in ("https://stryke.com", "https://garden.com",
                    "https://namada.com",
                    "https://chainsafe.com",
                    "https://erigon.com", "https://oplabs.com",
                    "https://stacker.com", "https://fbg.com",
                    "https://nascent.com",
                    "https://spartan.com", "https://zama.com",
                    "https://variant.com", "https://nostr.io"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 0, r["flags"])
                self.assertEqual(flag_points(r, "typo-squat"), 0, r["flags"])
                self.assertEqual(flag_points(r, "possible typo-squat"), 0, r["flags"])
                self.assertEqual(r["score"], 10, r)
                self.assertEqual(r["level"], "LOW")
                self.assertEqual(r["verdict"], "caution")
        # The exemption is surgical: the same brand word on a
        # different registrable domain is still flagged...
        for url in ("https://stryke-claim.com",
                    "https://garden-airdrop.com",
                    "https://namada-claim.com",
                    "https://zama-claim.com",
                    "https://variant-claim.com"):
            with self.subTest(url=url):
                r = ac.check_url(url)
                self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])
        # ...and a different brand in a subdomain of a
        # collision domain is still flagged.
        r = ac.check_url("https://uniswap.stryke.com")
        self.assertEqual(flag_points(r, "brand name"), 20, r["flags"])

    def test_v108_new_suspicious_tlds(self):
        for tld in ("systems", "global", "international", "homes",
                    "city", "earth", "center", "company", "group",
                    "team", "pub", "life"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v107_new_suspicious_tlds(self):
        for tld in ("guru", "ninja", "rocks", "cool", "today", "email",
                    "agency", "cheap", "download", "sucks", "fail",
                    "wtf"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v106_new_suspicious_tlds(self):
        for tld in ("best", "plus", "ooo", "red", "blue", "pink",
                    "black", "gold"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v105_new_suspicious_tlds(self):
        for tld in ("tattoo", "guide", "services", "solutions",
                    "support", "gdn", "run", "wang"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    def test_v104_new_suspicious_tlds(self):
        for tld in ("pics", "help", "world", "luxe", "cloud"):
            with self.subTest(tld=tld):
                r = ac.check_url(f"https://example-airdrop.{tld}")
                self.assertEqual(flag_points(r, "abused in phishing"), 15, r["flags"])

    # --- structural flags ----------------------------------------------------
    def test_ip_address(self):
        r = ac.check_url("https://192.168.0.1/airdrop")
        self.assertEqual(flag_points(r, "raw IP address"), 30, r["flags"])
        self.assertEqual(r["level"], "MEDIUM")

    def test_url_shortener(self):
        r = ac.check_url("https://bit.ly/abc123")
        self.assertEqual(flag_points(r, "URL shortener"), 15, r["flags"])

    def test_plain_http(self):
        r = ac.check_url("http://example-airdrop.xyz")
        self.assertEqual(flag_points(r, "plain HTTP"), 10, r["flags"])

    def test_punycode(self):
        r = ac.check_url("https://xn--uniswap-abc.org")
        self.assertEqual(flag_points(r, "punycode"), 40, r["flags"])
        self.assertEqual(r["level"], "HIGH")

    def test_redirect_same_domain_not_flagged_v106(self):
        # v1.0.6 bug fix: a redirect to a subdomain of the SAME
        # registrable domain (example.com -> www/app.example.com) used
        # to score +20 "Redirects to a different domain" — it never
        # leaves the domain. It must score 0 and get a note instead.
        class _Resp:
            def __init__(self, url):
                self.url = url
                self.history = []
            def close(self):
                pass
        for final in ("https://www.example.com/",
                      "https://app.example.com/"):
            with patch.object(ac.requests, "get", return_value=_Resp(final)), \
                    patch.object(ac, "domain_age_days", return_value=(1500, False)):
                r = ac.check_url("https://example.com")
            self.assertEqual(flag_points(r, "different domain"), 0, r["flags"])
            self.assertEqual(r["score"], 0, r)
            self.assertIn("within the same domain", " ".join(r["notes"]))

    def test_redirect_different_domain_still_flagged(self):
        # The same fix must still catch a hop to a genuinely different
        # registrable domain.
        class _Resp:
            def __init__(self, url):
                self.url = url
                self.history = []
            def close(self):
                pass
        with patch.object(ac.requests, "get",
                          return_value=_Resp("https://evil-claim.xyz/")), \
                patch.object(ac, "domain_age_days", return_value=(1500, False)):
            r = ac.check_url("https://example.com")
        self.assertEqual(flag_points(r, "different domain"), 20, r["flags"])

    def test_deep_subdomain_chain(self):
        r = ac.check_url("https://a.b.c.d.example.com")
        self.assertEqual(flag_points(r, "deep subdomain"), 5, r["flags"])

    def test_free_giveaway_keyword(self):
        r = ac.check_url("https://example.com/free-airdrop-giveaway")
        self.assertEqual(flag_points(r, "free / giveaway"), 5, r["flags"])

    def test_clean_unknown_domain_is_low(self):
        r = ac.check_url("https://not-a-brand.example.com")
        self.assertEqual(r["score"], 10)  # only "link did not resolve"
        self.assertEqual(r["level"], "LOW")

    # --- list contents -------------------------------------------------------
    def test_lists_contain_new_entries(self):
        for tld in ("shop", "link", "club", "cfd", "xin", "bond", "cc",
                    "pro", "qpon", "garden", "digital", "beer", "biz",
                    "asia", "su", "pics", "help", "world", "luxe", "cloud",
                    "tattoo", "guide", "services", "solutions", "support",
                    "gdn", "run", "wang",
                    "best", "plus", "ooo", "red", "blue", "pink",
                    "black", "gold",
                    "guru", "ninja", "rocks", "cool", "today", "email",
                    "agency", "cheap", "download", "sucks", "fail",
                    "wtf",
                    "systems", "global", "international", "homes",
                    "city", "earth", "center", "company", "group",
                    "team", "pub", "life",
                    "tube", "video", "audio", "photo", "photos",
                    "directory", "enterprises", "holdings",
                    "ventures", "bet", "casino", "poker", "xxx",
                    "sale", "deals", "games"):
            self.assertIn(tld, ac.SUSPICIOUS_TLDS)
        for domain in ("chain.link", "avax.network", "base.org", "sui.io",
                       "hyperliquid.xyz", "ledger.com", "dydx.trade",
                       "ton.org", "pump.fun", "world.org", "safe.global",
                       "mexc.com", "bscscan.com", "solflare.com",
                       "rocketpool.net", "walletconnect.com",
                       "li.fi", "0x.org", "hop.exchange", "velodrome.finance",
                       "aerodrome.finance", "cowswap.exchange", "paraswap.io",
                       "kyberswap.com", "defillama.com", "l2beat.com",
                       "exodus.com", "keplr.app", "argent.xyz", "rainbow.me",
                       "deribit.com", "bitmex.com", "squidrouter.com",
                       "orbiter.finance", "matcha.xyz", "redstone.finance",
                       "messari.io", "portalbridge.com", "mayan.finance",
                       "allbridge.io", "synapseprotocol.com",
                       "jumper.exchange", "bungee.exchange", "odos.xyz",
                       "tokenterminal.com", "bubblemaps.io", "dextools.io",
                       "leapwallet.io", "unisat.io", "xverse.app",
                       "tangem.com", "phemex.com", "lbank.com",
                       "whitebit.com", "bitpanda.com",
                       "ethereum.org", "bitcoin.org", "dogecoin.com",
                       "litecoin.org", "getmonero.org", "z.cash",
                       "cardano.org", "kusama.network",
                       "hedera.com", "algorand.com", "flow.com",
                       "tezos.com", "sei.io", "injective.com",
                       "zetachain.com", "flare.network", "metis.io",
                       "tether.to", "circle.com", "paxos.com",
                       "yearn.fi", "convexfinance.com", "aura.finance",
                       "beefy.finance", "liquity.org", "alchemix.fi",
                       "maple.finance", "gearbox.fi", "aevo.xyz",
                       "camelot.exchange", "quickswap.exchange",
                       "spooky.fi", "celer.network", "axelar.network",
                       "rango.exchange", "hashflow.com", "certik.com",
                       "openzeppelin.com", "consensys.io", "hardhat.org",
                       "blockscout.com", "tenderly.co", "quicknode.com",
                       "thirdweb.com", "metaplex.com", "meteora.ag",
                       "step.finance", "switchboard.xyz", "dymension.xyz",
                       "unstoppabledomains.com", "space.id",
                       "warpcast.com", "braavos.app", "blockchain.com",
                       "coincheck.com", "bitflyer.com", "poloniex.com",
                       "rarible.com", "superrare.com", "artblocks.io",
                       "mirror.xyz", "gnosis.io", "gitcoin.co",
                       "flashbots.net", "arweave.org", "filecoin.io",
                       "flipsidecrypto.xyz",
                       "fantom.foundation", "moonbeam.network",
                       "astar.network", "kava.io", "cronos.org",
                       "iotex.io", "harmony.one", "multiversx.com",
                       "neo.org", "waves.tech", "zilliqa.com",
                       "vechain.org", "theta.tv", "chiliz.com",
                       "iota.org", "oasisprotocol.org",
                       "secret.network", "immutable.com",
                       "roninchain.com", "skale.space",
                       "euler.finance", "spark.fi", "silo.finance",
                       "radiant.capital", "venus.io", "benqi.fi",
                       "traderjoexyz.com", "pangolin.exchange",
                       "apeswap.finance", "biswap.org", "woofi.com",
                       "vertexprotocol.com", "notional.finance",
                       "olympusdao.finance", "coinone.co.kr",
                       "korbit.co.kr", "bitbank.cc", "bitso.com",
                       "luno.com", "zebpay.com", "wazirx.com",
                       "coindcx.com", "bitkub.com", "indodax.com",
                       "glassnode.com", "cryptocompare.com",
                       "santiment.net", "intotheblock.com",
                       "chainalysis.com", "elliptic.co", "trmlabs.com",
                       "goldsky.com", "covalenthq.com", "ankr.com",
                       "relay.link", "socket.tech", "connext.network",
                       "looksrare.org", "x2y2.io", "layer3.xyz",
                       "rabbithole.gg", "guild.xyz",
                       "axieinfinity.com", "usdd.io", "angle.money",
                       "firstdigital.com", "trailofbits.com",
                       "quantstamp.com", "hacken.io", "slowmist.io",
                       "peckshield.com", "immunefi.com", "onekey.so",
                       "safepal.com", "subwallet.app", "talisman.xyz",
                       "novawallet.io", "token.im",
                       "bnbchain.org", "initia.xyz", "somnia.network",
                       "plume.org", "inkonchain.com", "unichain.org",
                       "katana.network", "tempo.xyz", "arc.network",
                       "risechain.com", "hemi.xyz", "nillion.com",
                       "bob.build", "lisk.com", "celo.org",
                       "mode.network", "sophon.xyz", "xdc.network",
                       "kujira.network", "stargaze.zone", "agoric.com",
                       "penumbra.zone", "evmos.org", "canto.io",
                       "centrifuge.io", "goldfinch.finance",
                       "truefi.io", "clearpool.finance", "lifinity.io",
                       "saros.finance", "marginfi.com", "solend.fi",
                       "zeta.markets", "flash.trade", "adrena.trade",
                       "perpetual.finance", "gains.trade",
                       "mux.network", "lyra.finance", "dopex.io",
                       "electrum.org", "sparrowwallet.com",
                       "bluewallet.io", "wasabiwallet.io",
                       "mycelium.com", "atomicwallet.io", "coinomi.com",
                       "guarda.com", "enjin.io", "coin98.com",
                       "bitkeep.com", "senderwallet.io",
                       "digifinex.com", "bitrue.com", "ascendex.com",
                       "bitvavo.com", "cex.io", "paxful.com",
                       "coinspot.com.au", "swyftx.com", "coins.ph",
                       "bit2me.com", "kaiko.com", "amberdata.io",
                       "coinmetrics.io", "moralis.io", "chainstack.com",
                       "lava.network", "pokt.network",
                       "subquery.network", "dappradar.com",
                       "cryptorank.io", "bittensor.com",
                       "render.network", "akash.network", "grass.io",
                       "availproject.org", "gensyn.ai",
                       "story.foundation", "quai.network", "aleo.org",
                       "aztec.network", "minaprotocol.com", "stacks.co",
                       "nervos.org", "confluxnetwork.org", "kaia.io",
                       "coredao.org", "b3.fun", "zircuit.com",
                       "fluid.io", "moonwell.fi", "zerolend.xyz",
                       "ionic.money", "kinetix.finance",
                       "saucerswap.finance", "helixapp.com",
                       "apex.exchange", "grvt.io", "paradex.trade",
                       "extended.exchange", "lighter.xyz",
                       "bitcoin.com", "bitopro.com", "max-exchange.com",
                       "btse.com", "probit.com", "deepcoin.com",
                       "okto.tech", "sequence.xyz", "privy.io",
                       "dynamic.xyz", "magic.link", "web3auth.io",
                       "supra.com", "everclear.org", "hyperlane.xyz",
                       "omni.network", "union.build", "polymerlabs.org",
                       "nosana.io", "fluence.network", "spheron.network",
                       "storj.io", "sia.tech", "sound.xyz",
                       "audius.co", "paragraph.xyz", "orb.club",
                       "phaver.com", "decentraland.org",
                       "sherlock.xyz", "code4rena.com", "cantina.xyz",
                       "secure3.io", "verichains.io",
                       "chainsecurity.com", "zellic.io", "spearbit.com",
                       "reserve.org", "gyro.money", "agora.finance",
                       "mountainprotocol.com", "m0.org", "tally.xyz",
                       "boardroom.io", "daodao.zone", "aragon.org",
                       "colony.io",
                       "kaspa.org", "xrpl.org", "ripple.com",
                       "stellar.org", "internetcomputer.org",
                       "ravencoin.org", "digibyte.org",
                       "bitcoincash.org", "nimiq.com", "oasys.games",
                       "peaq.network", "shardeum.org",
                       "manta.network", "e.cash", "golem.network",
                       "superfluid.finance", "sablier.com",
                       "prismafinance.com", "gravita.finance",
                       "tokemak.xyz", "redacted.finance",
                       "defisaver.com", "instadapp.io",
                       "snowtrace.io", "solana.fm", "solanabeach.io",
                       "celoscan.io", "ftmscan.com",
                       "lineascan.build", "blastscan.io",
                       "scrollscan.com", "berascan.com",
                       "sonicscan.org", "helius.dev", "syndica.io",
                       "wormholescan.io", "growthepie.xyz",
                       "primeintellect.ai", "nousresearch.com",
                       "allora.network", "humanityprotocol.com",
                       "levelusd.xyz", "fuzzland.io", "osec.io",
                       "codehawks.com", "cyfrin.io",
                       "runtimeverification.com", "hexens.io",
                       "mixbytes.io", "abdk.consulting",
                       "dedaub.com", "blocksec.com", "gopluslabs.io",
                       "scamsniffer.io", "revoke.cash", "forta.org",
                       "ambire.com", "blocto.app", "mathwallet.org",
                       "tokenpocket.pro", "gridplus.io",
                       "keystonewallet.com", "dcentwallet.com",
                       "hitbtc.com", "exmo.com", "latoken.com",
                       "zb.com", "coinmetro.com", "btcc.com",
                       "godsunchained.com", "splinterlands.com",
                       "illuvium.io", "treasure.lol", "sudoswap.xyz",
                       "nftx.io", "simplehash.com", "poap.xyz",
                       "nouns.wtf", "nouns.com"):
            self.assertIn(domain, ac.KNOWN_OFFICIAL)
        for word in ("sweepstakes", "raffle", "lottery", "jackpot",
                     "winner", "winners", "selected", "exclusive",
                     "limited", "urgent", "migrate", "migration",
                     "upgrade",
                     "kyc", "verification", "secure", "update",
                     "restore", "recover", "recovery", "sync",
                     "import", "backup", "seed", "phrase", "unlock",
                     "activate", "confirm", "approve", "gas",
                     "refund", "compensation", "insurance", "vote",
                     "governance", "delegate", "stake"):
            self.assertIn(word, ac.SCAM_WORDS)
        self.assertGreaterEqual(len(ac.KNOWN_OFFICIAL), 550)
        self.assertGreaterEqual(len(ac.SUSPICIOUS_TLDS), 137)
        # v1.1.0 correction: polkadot.com is a messaging app, not the
        # Polkadot network — it belongs in BRAND_COLLISIONS, not in
        # KNOWN_OFFICIAL (see test_brand_collision_domains_v110).
        self.assertIn("polkadot.com", ac.BRAND_COLLISIONS)
        self.assertNotIn("polkadot.com", ac.KNOWN_OFFICIAL)


class HelperTestCase(unittest.TestCase):
    def test_levenshtein(self):
        self.assertEqual(ac.levenshtein("kitten", "sitting"), 3)
        self.assertEqual(ac.levenshtein("", "abc"), 3)
        self.assertEqual(ac.levenshtein("same", "same"), 0)
        self.assertEqual(ac.levenshtein("uniswap", "uniswapp"), 1)

    def test_registrable_domain_public_suffixes(self):
        self.assertEqual(ac.registrable_domain("foo.bar.co.uk"), "bar.co.uk")
        self.assertEqual(ac.registrable_domain("a.b.c.vercel.app"), "c.vercel.app")
        self.assertEqual(ac.registrable_domain("uniswap.org"), "uniswap.org")
        self.assertEqual(ac.registrable_domain("www.bit.ly"), "bit.ly")

    def test_v118_list_sizes(self):
        # Pin the v1.1.8 list sizes so a future edit that silently
        # drops entries (or a bad merge) fails loudly here instead.
        self.assertEqual(len(ac.KNOWN_OFFICIAL), 1225)
        self.assertEqual(len(ac.SUSPICIOUS_TLDS), 281)
        self.assertEqual(len(ac.SCAM_WORDS), 277)
        self.assertEqual(len(ac.BRAND_COLLISIONS), 150)

    def test_glued_remainder_is_scam(self):
        self.assertTrue(ac.glued_remainder_is_scam("claim"))
        self.assertTrue(ac.glued_remainder_is_scam("xclaim"))
        self.assertTrue(ac.glued_remainder_is_scam("claim1"))
        self.assertTrue(ac.glued_remainder_is_scam("2xairdrop"))
        self.assertTrue(ac.glued_remainder_is_scam("x2claim"))
        self.assertTrue(ac.glued_remainder_is_scam("learn"))
        # v1.1.1: junk on BOTH sides of the scam word (at most 2
        # junk characters in total) counts too.
        self.assertTrue(ac.glued_remainder_is_scam("xclaim1"))
        self.assertTrue(ac.glued_remainder_is_scam("1airdrop2"))
        self.assertTrue(ac.glued_remainder_is_scam("xairdrop2"))
        self.assertFalse(ac.glued_remainder_is_scam("data"))
        self.assertFalse(ac.glued_remainder_is_scam("on"))
        self.assertFalse(ac.glued_remainder_is_scam("crafters"))
        self.assertFalse(ac.glued_remainder_is_scam("ing"))
        self.assertFalse(ac.glued_remainder_is_scam("swap"))
        self.assertFalse(ac.glued_remainder_is_scam("airdropper"))
        self.assertFalse(ac.glued_remainder_is_scam("xclaim12"))


# --- contract mode (mocked RPC / Sourcify / Blockscout) ----------------------

def _usdc_fetch_json(url, **kwargs):
    if "sourcify" in url:
        return {"match": "match"}
    if "smart-contracts" in url and USDC_IMPL.lower() in url.lower():
        return {"abi": [{"type": "function", "name": n} for n in
                        ("mint", "burn", "pause", "unpause", "blacklist",
                         "transferOwnership", "owner")]}
    if "smart-contracts" in url:
        return {"proxy_type": "eip1967",
                "implementations": [{"address_hash": USDC_IMPL}], "abi": []}
    if "/tokens/" in url and "/holders" in url:
        return {"items": [{"value": "6330000000000"},
                          {"value": "1705000000000"}]}
    if "/tokens/" in url:
        return {"total_supply": "100000000000000"}
    if "/addresses/" in url:
        return {"is_verified": True}
    return None


def _usdc_rpc(method, params):
    if method == "eth_getCode":
        return "0x6080604052"
    if method == "eth_call":
        return "0x" + "0" * 24 + USDC_OWNER[2:].lower()
    if method == "eth_getStorageAt":
        return "0x" + "0" * 64
    return None


class ContractTestCase(unittest.TestCase):
    def test_usdc_contract_case(self):
        # USDC is verified, proxied, and has mint/blacklist/pause by design
        # (fiat-backed stablecoin) — the tool must surface those
        # capabilities: proxy +10, mint +15, burn +10, pause +10,
        # blacklist +15, transferOwnership +5, owner +10 = 75 HIGH.
        with patch.object(ac, "fetch_json", side_effect=_usdc_fetch_json), \
                patch.object(ac, "rpc_call", side_effect=_usdc_rpc):
            r = ac.check_contract(USDC)
        self.assertEqual(r["score"], 75, r)
        self.assertEqual(r["level"], "HIGH")
        self.assertTrue(r["info"]["is_contract"])
        self.assertTrue(r["info"]["sourcify_verified"])
        self.assertTrue(r["info"]["blockscout_verified"])
        self.assertEqual(r["info"]["proxy_implementation"], USDC_IMPL)
        self.assertEqual(r["info"]["owner"], USDC_OWNER)
        for fn in ("mint", "burn", "pause", "blacklist", "transferOwnership"):
            self.assertIn(fn, r["info"]["dangerous_functions"])
        self.assertEqual(r["info"]["top_holder_pct"], 6.33)

    def test_eoa_address_is_not_a_contract(self):
        def _rpc(method, params):
            return "0x" if method == "eth_getCode" else None
        with patch.object(ac, "fetch_json", return_value=None), \
                patch.object(ac, "rpc_call", side_effect=_rpc):
            r = ac.check_contract("0x742d35Cc6634C0532925a3b844Bc454e4438f44e")
        self.assertEqual(r["score"], 30)
        self.assertEqual(r["level"], "HIGH")
        self.assertFalse(r["info"]["is_contract"])

    def test_unverified_contract_flagged(self):
        def _fetch(url, **kwargs):
            if "sourcify" in url:
                return None
            if "/addresses/" in url:
                return {"is_verified": False}
            return None
        def _rpc(method, params):
            if method == "eth_getCode":
                return "0x6080604052"
            if method == "eth_call":
                return "0x"
            if method == "eth_getStorageAt":
                return "0x" + "0" * 64
            return None
        with patch.object(ac, "fetch_json", side_effect=_fetch), \
                patch.object(ac, "rpc_call", side_effect=_rpc):
            r = ac.check_contract("0x0000000000000000000000000000000000000001")
        self.assertEqual(flag_points(r, "NOT verified"), 30, r["flags"])
        self.assertEqual(r["level"], "MEDIUM")

    def test_invalid_address(self):
        r = ac.check_contract("not-an-address")
        self.assertIn("error", r)


if __name__ == "__main__":
    unittest.main(verbosity=2)
