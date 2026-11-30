"""PR #58: Permanent Exit Mechanics, Fee-Covered Break-Even, Peak-Profit Locking,
Scratch-Loss Circuit-Breaker Protection, and ACTIVE_GUARD Persistence tests.

Pure stdlib unittest (zero pytest imports, zero bare assert).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import tempfile
from pathlib import Path
import unittest

from cas_forex_revamp.composition.autonomous_trader import (
    _compute_fx_fee_covering_be_cushion,
    _default_protection_params,
    _is_breakeven_scratch_close,
    _resolve_position_protection_thresholds,
)
from cas_forex_revamp.composition.parallel_tiers import ParallelTierEngine
from cas_forex_revamp.risk.demo_high_growth_profile import DemoHighGrowthProfile
from cas_forex_revamp.strategy.adaptive_strategy_lab import AdaptiveStrategyLab
from cas_forex_revamp.valve.daily_quota import (
    DailyQuotaGovernanceStore,
    QUOTA_STATUS_LOSS_TRIPPED,
    QUOTA_STATUS_OPEN,
)
from cas_forex_revamp.valve.tks_meta_valve_controller import load_default_forex_valve_gate
from cas_forex_revamp.ledger.unified_ledger import UnifiedRealTimeLedger
from cas_forex_revamp.venue.execution_event_bus import ExecutionEvent, ExecutionEventType
from cas_forex_revamp.venue.macro_weather_radar import (
    ENFORCEMENT_MODE_ACTIVE_GUARD,
    ENFORCEMENT_MODE_SHADOW,
    MacroWeatherRadar,
)

D = Decimal
T0 = datetime(2026, 11, 30, 14, 0, 0, tzinfo=timezone.utc)


class TestPr58ExitMechanicsAndScratchGuard(unittest.TestCase):
    def test_fx_1r_scaling_eliminates_static_37_5_pip_floor_and_covers_fees(self) -> None:
        # Reproduce exact production EURCHF / EURUSD / EURGBP setup: let_winners_run=True, ATR 1R = 10 pips (0.00100)
        cfg = _default_protection_params("EURCHF", D("1"), let_winners_run=True)
        # Verify static cfg still preserves PR46 invariants, while resolver scales directly off true 1R on FX!
        res = _resolve_position_protection_thresholds(
            cfg,
            initial_sl_distance=D("0.00100"),
            tick_size=D("0.00001"),
            let_winners_run=True,
            symbol="EURCHF",
            live_spread=D("0.00020"),
            current_excursion=D("0.00124"),
        )
        # Must trigger BE at exact 1.00R (10 pips), NEVER trapped behind 37.5 pips!
        self.assertEqual(res["be_trigger"], D("0.00100"))
        # Fee cushion for 2-pip spread: max(2.5 pips, 1.5*2 + 1.5 = 4.5 pips) -> 4.5 pips (capped at 0.45R = 4.5 pips)!
        self.assertGreaterEqual(res["be_offset"], D("0.00025"))
        self.assertEqual(res["be_offset"], D("0.00045"))
        # Trail activates at exact 1.50R (15 pips), NEVER trapped behind 56.25 pips!
        self.assertEqual(res["trail_activation"], D("0.00150"))
        self.assertEqual(res["trail_distance"], D("0.00075"))

    def test_progressive_peak_profit_tightening_at_180r_and_220r(self) -> None:
        cfg = _default_protection_params("GBPUSD", D("1"), let_winners_run=True)
        # At +1.87R (EURUSD peak last night) -> trail tightens from 0.75R to 0.50R (locks >= +1.37R!)
        res_187 = _resolve_position_protection_thresholds(
            cfg,
            initial_sl_distance=D("0.00100"),
            tick_size=D("0.00001"),
            let_winners_run=True,
            symbol="EURUSD",
            live_spread=D("0.00010"),
            current_excursion=D("0.00187"),
        )
        self.assertEqual(res_187["trail_distance"], D("0.00050"))

        # At +2.54R (GBPUSD peak last night) -> trail tightens to 0.35R (locks >= +2.19R instead of +0.44R!)
        res_254 = _resolve_position_protection_thresholds(
            cfg,
            initial_sl_distance=D("0.00100"),
            tick_size=D("0.00001"),
            let_winners_run=True,
            symbol="GBPUSD",
            live_spread=D("0.00010"),
            current_excursion=D("0.00254"),
        )
        self.assertEqual(res_254["trail_distance"], D("0.00035"))

        # Confirm NAS100 PR46 contract at +1.50R stays exact 0.75R (46.50) and tightens only above +1.80R
        cfg_nas = _default_protection_params("NAS100", D("1"), let_winners_run=True)
        res_nas_150 = _resolve_position_protection_thresholds(
            cfg_nas,
            initial_sl_distance=D("62.00"),
            tick_size=D("0.01"),
            let_winners_run=True,
            symbol="NAS100",
            live_spread=D("2.00"),
            current_excursion=D("93.00"),
        )
        self.assertEqual(res_nas_150["be_offset"], D("9.30"))
        self.assertEqual(res_nas_150["trail_distance"], D("46.50"))

    def test_fee_cushion_helper_handles_jpy_and_non_jpy_fx(self) -> None:
        jpy_pad = _compute_fx_fee_covering_be_cushion(
            symbol="USDJPY",
            initial_sl_distance=D("0.200"),
            tick_size=D("0.001"),
            live_spread=D("0.015"),
        )
        # 1.5 * 0.015 + 1.5 * 0.01 = 0.0375 -> 0.038 >= 2.5 pips (0.025)
        self.assertEqual(jpy_pad, D("0.038"))
        # Index returns 0 so index PR21/PR46 offsets remain untouched
        idx_pad = _compute_fx_fee_covering_be_cushion(
            symbol="NAS100",
            initial_sl_distance=D("62.00"),
            tick_size=D("0.01"),
            live_spread=D("2.00"),
        )
        self.assertEqual(idx_pad, D("0"))

    def test_parallel_tiers_fx_locks_fee_covered_be_at_068r_and_mid_floor_at_115r(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            gate = load_default_forex_valve_gate()
            lab = AdaptiveStrategyLab(db_path=td_path / "lab.sqlite3")
            eng = ParallelTierEngine(
                td_path / "tiers.sqlite3",
                valve_gate=gate,
                demo_high_growth=DemoHighGrowthProfile(enabled=True, let_winners_run=True),
                clock=lambda: T0,
            )
            eng.bind_adaptive_strategy_lab(lab)
            q0 = {
                "EURCHF": (D("0.91500"), D("0.91510")),
                "USDCHF": (D("0.88000"), D("0.88010")),
                "EURUSD": (D("1.10000"), D("1.10010")),
            }
            # Open SELL on EURCHF at bid 0.91500 with 10-pip initial SL (0.91600)
            eng.process_tick(
                quotes=q0,
                signal={
                    "symbol": "EURCHF",
                    "side": "SELL",
                    "stop_price": "0.91600",
                    "take_profit_price": "0.91200",
                    "regime": "STRONG_TREND",
                },
                now=T0,
            )
            # Move +7.2 pips (+0.72R, like EURGBP last night) -> MUST lock BREAKEVEN_LOCKED strictly below entry!
            q_be = {**q0, "EURCHF": (D("0.91418"), D("0.91428"))}
            eng.process_tick(quotes=q_be, signal=None, now=T0 + timedelta(seconds=5))
            import sqlite3
            con = sqlite3.connect(str(td_path / "tiers.sqlite3"))
            try:
                rows_be = con.execute("SELECT protection_stage, stop_loss, entry_price FROM tier_positions").fetchall()
            finally:
                con.close()
            self.assertGreaterEqual(len(rows_be), 1)
            for stage, sl_s, ep_s in rows_be:
                self.assertEqual(stage, "BREAKEVEN_LOCKED")
                # SELL BE stop must be strictly below entry by >= 2.5 pips (0.00025)!
                self.assertLessEqual(D(sl_s), D(ep_s) - D("0.00025"))

            # Move +12.4 pips (+1.24R, like EURCHF last night) -> MUST lock >= +0.50R profit (TRAILING_PROFIT)!
            q_mid = {**q0, "EURCHF": (D("0.91366"), D("0.91376"))}
            eng.process_tick(quotes=q_mid, signal=None, now=T0 + timedelta(seconds=10))
            con = sqlite3.connect(str(td_path / "tiers.sqlite3"))
            try:
                rows_mid = con.execute("SELECT protection_stage, stop_loss, entry_price FROM tier_positions").fetchall()
            finally:
                con.close()
            for stage, sl_s, ep_s in rows_mid:
                self.assertEqual(stage, "TRAILING_PROFIT")
                self.assertLessEqual(D(sl_s), D(ep_s) - D("0.00050"))

    def test_scratch_classification_and_streak_protection_preserve_dollar_caps(self) -> None:
        # 1) Tiny -$16.94 break-even scratch on $133,500 equity is a scratch; -$391.23 INITIAL_SL is a real loss!
        self.assertTrue(
            _is_breakeven_scratch_close(
                pnl_usd=D("-16.94"),
                protection_stage="BREAKEVEN_LOCKED",
                starting_equity_usd=D("133507.96"),
                peak_excursion_r=D("0.7188"),
            )
        )
        self.assertTrue(
            _is_breakeven_scratch_close(
                pnl_usd=D("-16.94"),
                protection_stage="INITIAL_SL",
                starting_equity_usd=D("133507.96"),
                peak_excursion_r=D("0.7188"),
            )
        )
        self.assertFalse(
            _is_breakeven_scratch_close(
                pnl_usd=D("-391.23"),
                protection_stage="INITIAL_SL",
                starting_equity_usd=D("133507.96"),
                peak_excursion_r=D("0.1842"),
            )
        )
        # Flash-crash gap blow-through (-$1,000) on a BE stop is STILL counted as a real loss!
        self.assertFalse(
            _is_breakeven_scratch_close(
                pnl_usd=D("-1000.00"),
                protection_stage="BREAKEVEN_LOCKED",
                starting_equity_usd=D("133507.96"),
                peak_excursion_r=D("0.85"),
            )
        )

        # 2) DailyQuotaGovernanceStore: 2 real losses + 1 scratch stays OPEN (consec=2), 3rd REAL loss trips lock!
        with tempfile.TemporaryDirectory() as td:
            dq = DailyQuotaGovernanceStore(
                Path(td) / "dq.sqlite3",
                max_loss_usd=D("5000.00"),
                max_consecutive_losses=3,
            )
            s1 = dq.record_realized_trade(D("-391.23"), symbol="GBPUSD", ticket="t1", starting_equity=D("133500"), now=T0)
            s2 = dq.record_realized_trade(D("-238.21"), symbol="EURUSD", ticket="t2", starting_equity=D("133500"), now=T0 + timedelta(minutes=5))
            self.assertEqual(s2["consecutive_losses"], 2)
            self.assertEqual(s2["status"], QUOTA_STATUS_OPEN)

            # Break-even scratch deducts exact -$16.94 from dollar P&L, but does NOT trip 3-loss lockout!
            s3 = dq.record_realized_trade(
                D("-16.94"),
                symbol="EURGBP",
                ticket="t3",
                starting_equity=D("133500"),
                now=T0 + timedelta(minutes=10),
                is_breakeven_scratch=True,
            )
            self.assertEqual(s3["consecutive_losses"], 2)
            self.assertEqual(s3["status"], QUOTA_STATUS_OPEN)
            self.assertTrue(s3["new_risk_allowed"])
            self.assertEqual(s3["realized_net_pnl_usd"], "-646.38")

            # A genuine 3rd loss STILL strictly trips DAILY_LOSS_CIRCUIT_TRIPPED!
            s4 = dq.record_realized_trade(D("-300.00"), symbol="EURCHF", ticket="t4", starting_equity=D("133500"), now=T0 + timedelta(minutes=15))
            self.assertEqual(s4["consecutive_losses"], 3)
            self.assertEqual(s4["status"], QUOTA_STATUS_LOSS_TRIPPED)
            self.assertFalse(s4["new_risk_allowed"])

        # 3) UnifiedRealTimeLedger: BREAKEVEN_SCRATCH ExecutionEvent deducts exact dollars without tripping streak lock
        with tempfile.TemporaryDirectory() as td2:
            ul = UnifiedRealTimeLedger(
                Path(td2) / "ledger.sqlite3",
                principal_usd=D("100000"),
                initial_equity_usd=D("100000"),
                daily_max_loss_usd=D("5000"),
                max_consecutive_losses=3,
                clock=lambda: T0,
            )
            ul.record_realized_trade(trade_id="l1", symbol="GBPUSD", broker_id="LHFX_MT5", realized_pnl_usd=D("-300"), occurred_at=T0)
            ul.record_realized_trade(trade_id="l2", symbol="EURUSD", broker_id="LHFX_MT5", realized_pnl_usd=D("-200"), occurred_at=T0 + timedelta(minutes=1))
            ev_scratch = ExecutionEvent(
                event_id="l3-scratch",
                event_type=ExecutionEventType.SL_HIT,
                broker_id="LHFX_MT5",
                symbol="EURGBP",
                order_id="ord-3",
                position_ticket="t3",
                side="SELL",
                quantity_lots=D("1.00"),
                price=D("0.85000"),
                realized_pnl_usd=D("-16.94"),
                timestamp_utc=(T0 + timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                reason="BREAKEVEN_SCRATCH",
            )
            snap_s = ul.record_execution_event(ev_scratch)
            self.assertEqual(snap_s.daily_consecutive_losses, 2)
            self.assertFalse(snap_s.daily_loss_locked)
            self.assertEqual(snap_s.daily_realized_pnl_usd, D("-516.94"))

    def test_macro_weather_radar_persists_active_guard_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "macro_radar_mode.json"
            r1 = MacroWeatherRadar(state_path=sp, clock=lambda: T0)
            self.assertEqual(r1.enforcement_mode, ENFORCEMENT_MODE_SHADOW)
            r1.set_enforcement_mode(ENFORCEMENT_MODE_ACTIVE_GUARD, actor="cockpit_owner")
            self.assertEqual(r1.enforcement_mode, ENFORCEMENT_MODE_ACTIVE_GUARD)
            self.assertTrue(sp.exists())

            # Fresh instance simulating server reboot loads persisted ACTIVE_GUARD automatically!
            r2 = MacroWeatherRadar(state_path=sp, clock=lambda: T0)
            self.assertEqual(r2.enforcement_mode, ENFORCEMENT_MODE_ACTIVE_GUARD)
            self.assertTrue(r2.enabled)

            # Corrupt state file safely falls back to SHADOW without crashing
            sp.write_text("{not valid json", encoding="utf-8")
            r3 = MacroWeatherRadar(state_path=sp, clock=lambda: T0)
            self.assertEqual(r3.enforcement_mode, ENFORCEMENT_MODE_SHADOW)


if __name__ == "__main__":
    unittest.main()
