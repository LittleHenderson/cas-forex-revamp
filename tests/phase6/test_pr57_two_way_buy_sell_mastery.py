"""PR #57 tests: Two-Way BUY/SELL Profit Mastery, Directional Tailwind Mapping & Lab Scorecard."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import tempfile
import unittest

from cas_forex_revamp.contracts import Side
from cas_forex_revamp.operator.frontier_backends import EXPLAINER_SYSTEM_PROMPT
from cas_forex_revamp.strategy.adaptive_strategy_lab import AdaptiveStrategyLab
from cas_forex_revamp.venue.macro_weather_radar import (
    BIAS_BEARISH_USD,
    BIAS_BULLISH_USD,
    MacroWeatherRadar,
)


def _make_bias_transport(*, hawkish: bool):
    k_title = (
        "Will the Federal Reserve Hike rates by 25bps at their December 2026 meeting?"
        if hawkish
        else "Will the Federal Reserve cut rates at their December 2026 meeting?"
    )
    p_title = (
        "Will the Fed increase interest rates by 25 bps after the December 2026 meeting?"
        if hawkish
        else "Will the Fed decrease interest rates by 25 bps after the December 2026 meeting?"
    )

    def _transport(url: str, _timeout: float, _max_bytes: int) -> bytes:
        if "kalshi.com" in url:
            if "series_ticker=KXFEDDECISION" in url:
                return json.dumps(
                    {
                        "markets": [
                            {
                                "ticker": "KXFEDDECISION-26DEC-DIR",
                                "title": k_title,
                                "yes_bid_dollars": "0.9100",
                                "yes_ask_dollars": "0.9300",
                                "volume_24h": "300000",
                                "close_time": "2026-12-09T18:59:00Z",
                            }
                        ]
                    }
                ).encode("utf-8")
            return json.dumps({"markets": []}).encode("utf-8")
        return json.dumps(
            [
                {
                    "slug": "fed-dir-dec-2026",
                    "question": p_title,
                    "outcomePrices": '["0.9200", "0.0800"]',
                    "volume24hr": "200000",
                    "endDate": "2026-12-10T00:00:00Z",
                }
            ]
        ).encode("utf-8")

    return _transport


class TestPr57TwoWayBuySellMastery(unittest.TestCase):
    def test_macro_radar_maps_both_rising_buy_and_falling_sell_tailwinds_and_headwinds(self) -> None:
        t0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)
        bull_radar = MacroWeatherRadar(transport=_make_bias_transport(hawkish=True), clock=lambda: t0)
        s_bull = bull_radar.refresh(now=t0)
        self.assertEqual(s_bull["usd_bias"], BIAS_BULLISH_USD)

        # Stronger USD -> BUY USDJPY rises (TAILWIND) AND SELL EURUSD / SELL XAUUSD falls (TAILWIND)!
        obs_buy_usdjpy = bull_radar.observe_trade_proposal(symbol="USDJPY", side="BUY", now=t0)
        self.assertEqual(obs_buy_usdjpy["directional_fit"], "ALIGNED_TAILWIND")
        self.assertEqual(obs_buy_usdjpy["profit_mechanism"], "BUY_PROFITS_WHEN_PRICE_RISES")
        self.assertIn("TAILWIND", obs_buy_usdjpy["directional_guidance"])

        obs_sell_eurusd = bull_radar.observe_trade_proposal(symbol="EURUSD", side="SELL", now=t0)
        self.assertEqual(obs_sell_eurusd["directional_fit"], "ALIGNED_TAILWIND")
        self.assertEqual(obs_sell_eurusd["profit_mechanism"], "SELL_PROFITS_WHEN_PRICE_FALLS")
        self.assertIn("profits on price fall", obs_sell_eurusd["directional_guidance"])

        obs_sell_gold = bull_radar.observe_trade_proposal(symbol="XAUUSD", side="SELL", now=t0)
        self.assertEqual(obs_sell_gold["directional_fit"], "ALIGNED_TAILWIND")
        self.assertEqual(obs_sell_gold["profit_mechanism"], "SELL_PROFITS_WHEN_PRICE_FALLS")

        # Fighting Stronger USD -> BUY EURUSD is HEADWIND
        obs_buy_eurusd = bull_radar.observe_trade_proposal(symbol="EURUSD", side="BUY", now=t0)
        self.assertEqual(obs_buy_eurusd["directional_fit"], "AGAINST_HEADWIND")
        self.assertIn("HEADWIND", obs_buy_eurusd["directional_guidance"])

        # Inverse: Weaker USD -> BUY EURUSD is TAILWIND and SELL USDJPY is TAILWIND!
        bear_radar = MacroWeatherRadar(transport=_make_bias_transport(hawkish=False), clock=lambda: t0)
        s_bear = bear_radar.refresh(now=t0)
        self.assertEqual(s_bear["usd_bias"], BIAS_BEARISH_USD)
        self.assertEqual(
            bear_radar.observe_trade_proposal(symbol="EURUSD", side="BUY", now=t0)["directional_fit"],
            "ALIGNED_TAILWIND",
        )
        self.assertEqual(
            bear_radar.observe_trade_proposal(symbol="USDJPY", side="SELL", now=t0)["directional_fit"],
            "ALIGNED_TAILWIND",
        )

    def test_adaptive_strategy_lab_tracks_separate_buy_vs_sell_accuracy_and_injects_prompt_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "lab.sqlite3"
            t0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)
            lab = AdaptiveStrategyLab(db_path=db_path, clock=lambda: t0)

            # Empty initial state
            dm0 = lab.directional_mastery_summary()
            self.assertEqual(dm0["buy_trades"], 0)
            self.assertEqual(dm0["sell_trades"], 0)
            self.assertIn("BUY profits when price RISES", dm0["two_way_rule"])
            self.assertIn("SELL profits when price FALLS", dm0["two_way_rule"])

            # Record 2 BUY trades (1 win, 1 loss) and 2 SELL trades (2 wins)
            lab.record_trade_close(
                trade_id="t-buy-1",
                strategy_id="S1_M5_ALIGNED_TREND_PULLBACK",
                symbol="USDJPY",
                side=Side.BUY,
                net_pnl_usd=Decimal("420.00"),
                initial_risk_usd=Decimal("200.00"),
                session_region="NEW_YORK",
                entry_regime="STRONG_TREND",
                source_channel="LIVE_DEMO",
                current_equity_usd=Decimal("300000.00"),
                starting_principal_usd=Decimal("300000.00"),
                vault_sweep_ratio=Decimal("0.50"),
                now=t0,
            )
            lab.record_trade_close(
                trade_id="t-buy-2",
                strategy_id="S1_M5_ALIGNED_TREND_PULLBACK",
                symbol="EURUSD",
                side=Side.BUY,
                net_pnl_usd=Decimal("-100.00"),
                initial_risk_usd=Decimal("200.00"),
                session_region="NEW_YORK",
                entry_regime="STRONG_TREND",
                source_channel="LIVE_DEMO",
                current_equity_usd=Decimal("300000.00"),
                starting_principal_usd=Decimal("300000.00"),
                vault_sweep_ratio=Decimal("0.50"),
                now=t0,
            )
            lab.record_trade_close(
                trade_id="t-sell-1",
                strategy_id="S1_M5_ALIGNED_TREND_PULLBACK",
                symbol="EURUSD",
                side=Side.SELL,
                net_pnl_usd=Decimal("350.00"),
                initial_risk_usd=Decimal("200.00"),
                session_region="LONDON",
                entry_regime="STRONG_TREND",
                source_channel="LIVE_DEMO",
                current_equity_usd=Decimal("300000.00"),
                starting_principal_usd=Decimal("300000.00"),
                vault_sweep_ratio=Decimal("0.50"),
                now=t0,
            )
            lab.record_trade_close(
                trade_id="t-sell-2",
                strategy_id="S1_M5_ALIGNED_TREND_PULLBACK",
                symbol="XAUUSD",
                side=Side.SELL,
                net_pnl_usd=Decimal("250.00"),
                initial_risk_usd=Decimal("200.00"),
                session_region="LONDON",
                entry_regime="STRONG_TREND",
                source_channel="LIVE_DEMO",
                current_equity_usd=Decimal("300000.00"),
                starting_principal_usd=Decimal("300000.00"),
                vault_sweep_ratio=Decimal("0.50"),
                now=t0,
            )

            dm = lab.directional_mastery_summary()
            self.assertEqual(dm["buy_trades"], 2)
            self.assertEqual(dm["buy_wins"], 1)
            self.assertEqual(dm["buy_win_rate_pct"], "50.00")
            self.assertEqual(dm["buy_net_pnl_usd"], "320.00")
            self.assertEqual(dm["sell_trades"], 2)
            self.assertEqual(dm["sell_wins"], 2)
            self.assertEqual(dm["sell_win_rate_pct"], "100.00")
            self.assertEqual(dm["sell_net_pnl_usd"], "600.00")
            self.assertEqual(dm["total_trades"], 4)

            # Prompt memory block includes explicit two-way rule + BUY & SELL scorecard within max_bytes
            block = lab.build_prompt_memory_block(
                symbol="EURUSD",
                session_region="LONDON",
                entry_regime="STRONG_TREND",
                max_bytes=950,
            )
            self.assertLessEqual(len(block.encode("ascii")), 950)
            self.assertIn("TWO_WAY_RULE:", block)
            self.assertIn("SELL profits on falling prices", block)
            self.assertIn("BUY=1/2 (50.00%,$320.00)", block)
            self.assertIn("SELL=2/2 (100.00%,$600.00)", block)

            # Reload from SQLite proves durable restart parity!
            lab_reloaded = AdaptiveStrategyLab(db_path=db_path, clock=lambda: t0)
            dm_reload = lab_reloaded.directional_mastery_summary()
            self.assertEqual(dm_reload["buy_trades"], 2)
            self.assertEqual(dm_reload["sell_trades"], 2)
            self.assertEqual(dm_reload["sell_net_pnl_usd"], "600.00")

    def test_explainer_system_prompt_contains_two_way_profit_mastery_and_macro_radar(self) -> None:
        self.assertIn("Two-Way Profit Mastery", EXPLAINER_SYSTEM_PROMPT)
        self.assertIn("BUY makes money when prices rise", EXPLAINER_SYSTEM_PROMPT)
        self.assertIn("SELL makes money when prices fall", EXPLAINER_SYSTEM_PROMPT)
        self.assertIn("Kalshi & Polymarket Macro Weather Radar", EXPLAINER_SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
