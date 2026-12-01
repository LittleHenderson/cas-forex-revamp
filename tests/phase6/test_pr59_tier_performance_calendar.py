"""PR #59: Tier Performance Calendar backend & HTTP endpoint tests.

Pure stdlib unittest (zero pytest imports, zero bare assert).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import http.client
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import urllib.parse

from cas_forex_revamp.composition.live_cockpit_server import LoopbackCockpitServer
from cas_forex_revamp.composition.parallel_tiers import ParallelTierEngine
from cas_forex_revamp.contracts.primitives import ContractError
from cas_forex_revamp.valve.tks_meta_valve_controller import load_default_forex_valve_gate

REPO_ROOT = Path(__file__).resolve().parents[2]
D = Decimal
T_NOW = datetime(2026, 12, 1, 16, 0, 0, tzinfo=timezone.utc)


def _seed_closed_trade(
    db_path: Path,
    *,
    trade_id: str,
    tier_id: str,
    symbol: str,
    side: str,
    net_pnl_usd: str,
    commission_usd: str,
    close_reason: str,
    opened_at: str,
    closed_at: str,
) -> None:
    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            """
            INSERT INTO tier_closed_trades (
                trade_id, tier_id, symbol, side, units, entry_price, exit_price,
                commission_usd, net_pnl_usd, close_reason, opened_at, closed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trade_id,
                tier_id,
                symbol,
                side,
                "100000",
                "1.10000",
                "1.10250",
                commission_usd,
                net_pnl_usd,
                close_reason,
                opened_at,
                closed_at,
            ),
        )
        con.commit()
    finally:
        con.close()


class TestPr59TierPerformanceCalendar(unittest.TestCase):
    def test_calendar_snapshot_exact_decimals_tiers_months_and_sessions(self) -> None:
        gate = load_default_forex_valve_gate()
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "parallel_tiers.sqlite3"
            eng = ParallelTierEngine(db_path, valve_gate=gate, clock=lambda: T_NOW)

            # Seed 3 trades across 2 months, 2 tiers, and Asia / London / New York sessions
            # 1) 2026-12-01 05:17:34Z -> 2026-11-30 21:17:34 PST (Asia session, Nov 30 Pacific!)
            _seed_closed_trade(
                db_path,
                trade_id="t-nov-asia",
                tier_id="TIER_1_CURRENT",
                symbol="EURUSD",
                side="BUY",
                net_pnl_usd="303.60",
                commission_usd="12.00",
                close_reason="TAKE_PROFIT",
                opened_at="2026-12-01T04:10:00Z",
                closed_at="2026-12-01T05:17:34Z",
            )
            # 2) 2026-12-01 10:05:55Z -> 2026-12-01 02:05:55 PST (London session, Dec 1 Pacific!)
            _seed_closed_trade(
                db_path,
                trade_id="t-dec-london",
                tier_id="TIER_1_CURRENT",
                symbol="GBPUSD",
                side="SELL",
                net_pnl_usd="1067.22",
                commission_usd="14.50",
                close_reason="TAKE_PROFIT",
                opened_at="2026-12-01T09:15:00Z",
                closed_at="2026-12-01T10:05:55Z",
            )
            # 3) 2026-12-01 15:30:56Z -> 2026-12-01 07:30:56 PST (New York session, Dec 1 Pacific!)
            _seed_closed_trade(
                db_path,
                trade_id="t-dec-ny",
                tier_id="TIER_2_1000",
                symbol="EURGBP",
                side="SELL",
                net_pnl_usd="-47.05",
                commission_usd="2.10",
                close_reason="STOP_LOSS",
                opened_at="2026-12-01T14:50:00Z",
                closed_at="2026-12-01T15:30:56Z",
            )

            # Default selects newest Pacific month (2026-12) across ALL 5 tiers
            snap = eng.calendar_snapshot()
            self.assertEqual(snap["schema"], "cas-forex.tier-calendar/1")
            self.assertEqual(snap["timezone"], "America/Los_Angeles")
            self.assertEqual(snap["selected_month"], "2026-12")
            self.assertEqual(snap["selected_tier_id"], "ALL")
            self.assertEqual(snap["available_months"], ["2026-12", "2026-11"])
            self.assertEqual(len(snap["tiers"]), 5)

            ms = snap["month_summary"]
            self.assertEqual(ms["total_trades"], 2)
            self.assertEqual(ms["wins"], 1)
            self.assertEqual(ms["losses"], 1)
            self.assertEqual(ms["net_pnl_usd"], "1020.17")
            self.assertEqual(ms["gross_won_usd"], "1067.22")
            self.assertEqual(ms["gross_lost_usd"], "-47.05")
            self.assertEqual(ms["by_session"]["LONDON"]["net_pnl_usd"], "1067.22")
            self.assertEqual(ms["by_session"]["NEW_YORK"]["net_pnl_usd"], "-47.05")

            self.assertEqual(len(snap["days"]), 1)
            day1 = snap["days"][0]
            self.assertEqual(day1["date"], "2026-12-01")
            self.assertEqual(day1["sessions"], ["LONDON", "NEW_YORK"])
            self.assertEqual(day1["markets"], ["EURGBP", "GBPUSD"])
            self.assertEqual(len(day1["trades"]), 2)
            self.assertEqual(day1["trades"][0]["symbol"], "EURGBP")
            self.assertEqual(day1["trades"][0]["session"], "NEW_YORK")
            self.assertEqual(day1["trades"][1]["symbol"], "GBPUSD")
            self.assertEqual(day1["trades"][1]["session"], "LONDON")

            # Filter to TIER_2_1000 only
            snap_t2 = eng.calendar_snapshot(month="2026-12", tier_id="TIER_2_1000")
            self.assertEqual(snap_t2["selected_tier_id"], "TIER_2_1000")
            self.assertEqual(snap_t2["month_summary"]["total_trades"], 1)
            self.assertEqual(snap_t2["month_summary"]["net_pnl_usd"], "-47.05")

            # Filter to 2026-11 Pacific (catches 2026-12-01T05:17:34Z = 2026-11-30 21:17:34 PST!)
            snap_nov = eng.calendar_snapshot(month="2026-11")
            self.assertEqual(snap_nov["month_summary"]["total_trades"], 1)
            self.assertEqual(snap_nov["days"][0]["date"], "2026-11-30")
            self.assertEqual(snap_nov["days"][0]["trades"][0]["session"], "ASIA")
            self.assertEqual(snap_nov["days"][0]["trades"][0]["net_pnl_usd"], "303.60")

            # Invalid month / SQL-injection tier_id fail closed cleanly
            with self.assertRaises(ContractError):
                eng.calendar_snapshot(month="2026-13")
            with self.assertRaises(ContractError):
                eng.calendar_snapshot(tier_id="TIER_1_CURRENT; DROP TABLE tier_closed_trades")

    def test_cockpit_http_tier_calendar_auth_query_validation_and_ui_asset(self) -> None:
        gate = load_default_forex_valve_gate()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            eng = ParallelTierEngine(td_path / "tiers.sqlite3", valve_gate=gate, clock=lambda: T_NOW)
            _seed_closed_trade(
                td_path / "tiers.sqlite3",
                trade_id="http-t1",
                tier_id="TIER_5_300",
                symbol="AUDUSD",
                side="BUY",
                net_pnl_usd="15.25",
                commission_usd="0.40",
                close_reason="TAKE_PROFIT",
                opened_at="2026-12-01T12:00:00Z",
                closed_at="2026-12-01T13:15:00Z",
            )
            srv = LoopbackCockpitServer(
                repo_root=REPO_ROOT,
                host="127.0.0.1",
                port=0,
                emergency_port=0,
                parallel_tiers=eng,
                token_file=str(td_path / ".cockpit_token"),
            )
            srv.start()
            try:
                parsed_base = urllib.parse.urlparse(srv.base_url)
                host = parsed_base.hostname or "127.0.0.1"
                port = int(parsed_base.port or 80)
                token = srv.auth_token
                # 1) Unauthenticated rejected 401
                conn = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    conn.request("GET", "/api/parallel-tiers/calendar")
                    r_unauth = conn.getresponse()
                    r_unauth.read()
                    self.assertEqual(r_unauth.status, 401)
                finally:
                    conn.close()

                # 2) Authenticated GET returns exact calendar JSON
                conn = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    conn.request(
                        "GET",
                        "/api/parallel-tiers/calendar?month=2026-12&tier_id=TIER_5_300",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    r_ok = conn.getresponse()
                    body = json.loads(r_ok.read().decode("utf-8"))
                    self.assertEqual(r_ok.status, 200)
                    self.assertEqual(body["selected_tier_id"], "TIER_5_300")
                    self.assertEqual(body["month_summary"]["net_pnl_usd"], "15.25")
                    self.assertEqual(body["days"][0]["trades"][0]["symbol"], "AUDUSD")
                finally:
                    conn.close()

                # 3) Invalid query param rejected 400
                conn = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    conn.request(
                        "GET",
                        "/api/parallel-tiers/calendar?month=bad-month",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    r_bad = conn.getresponse()
                    r_bad.read()
                    self.assertEqual(r_bad.status, 400)
                finally:
                    conn.close()

                # 4) Static UI module served cleanly 200 OK
                conn = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    conn.request("GET", "/ui/src/tier-calendar-panel.mjs")
                    r_js = conn.getresponse()
                    js_bytes = r_js.read()
                    self.assertEqual(r_js.status, 200)
                    self.assertIn(b"renderTierCalendarPanel", js_bytes)
                finally:
                    conn.close()
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
