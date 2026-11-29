"""PR #54 tests: Phase 1 Read-Only Kalshi & Polymarket Macro Weather Radar (unittest-native)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import http.client
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from cas_forex_revamp.composition.autonomous_trader import AutonomousAiTrader
from cas_forex_revamp.composition.live_cockpit_server import (
    LoopbackCockpitServer,
    assert_safe_ai_catalog_payload,
)
from cas_forex_revamp.contracts import ContractError
from cas_forex_revamp.operator.frontier_backends import FrontierModelRegistry
from cas_forex_revamp.valve.aggression_dial import AggressionDialStore
from cas_forex_revamp.valve.tks_meta_valve_controller import (
    PeakEquityStore,
    load_default_forex_valve_gate,
)
from cas_forex_revamp.venue.dual_shield_router import DualShieldBrokerRouter
from cas_forex_revamp.venue.macro_weather_radar import (
    ADVISORY_CAUTIOUS_SIZE,
    ADVISORY_DIAL_SAFE_020,
    ADVISORY_NORMAL,
    ADVISORY_PAUSE_NEW_ENTRIES,
    BIAS_BEARISH_USD,
    BIAS_BULLISH_USD,
    ENFORCEMENT_MODE_ACTIVE_GUARD,
    ENFORCEMENT_MODE_SHADOW,
    MacroWeatherRadar,
    UNCERTAINTY_CALM,
    UNCERTAINTY_COIN_FLIP,
    WEATHER_CLEAR,
    WEATHER_SEVERE_STORM,
    WEATHER_STORM,
    WEATHER_WATCH,
    validate_macro_radar_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MACRO_RADAR_SCHEMA = json.loads((REPO_ROOT / "docs/contracts/macro-radar.schema.json").read_text(encoding="utf-8"))
AI_TRADER_SCHEMA = json.loads((REPO_ROOT / "docs/contracts/ai-trader.schema.json").read_text(encoding="utf-8"))
MACRO_VALIDATOR = Draft202012Validator(MACRO_RADAR_SCHEMA)
AI_TRADER_VALIDATOR = Draft202012Validator(AI_TRADER_SCHEMA)


def _kalshi_payload(markets: list[dict]) -> bytes:
    return json.dumps({"markets": markets}).encode("utf-8")


def _poly_payload(markets: list[dict]) -> bytes:
    return json.dumps(markets).encode("utf-8")


def _make_stub_transport(kalshi_yes: str, poly_yes: str, *, title_k: str | None = None, title_p: str | None = None):
    k_title = title_k or "Will the Federal Reserve Hike rates by 25bps at their December 2026 meeting?"
    p_title = title_p or "Will the Fed increase interest rates by 25 bps after the December 2026 meeting?"

    def _transport(url: str, _timeout: float, _max_bytes: int) -> bytes:
        if "kalshi.com" in url:
            if "series_ticker=KXFEDDECISION" in url:
                return _kalshi_payload(
                    [
                        {
                            "ticker": "KXFEDDECISION-26DEC-H25",
                            "title": k_title,
                            "yes_bid_dollars": kalshi_yes,
                            "yes_ask_dollars": kalshi_yes,
                            "last_price_dollars": kalshi_yes,
                            "volume_24h": "420000",
                            "close_time": "2026-12-09T18:59:00Z",
                        },
                        {
                            "ticker": "KXFEDDECISION-26DEC-H0",
                            "title": "Will the Federal Reserve Hike rates by 0bps at their December 2026 meeting?",
                            "yes_bid_dollars": "0.0400",
                            "yes_ask_dollars": "0.0500",
                            "last_price_dollars": "0.0450",
                            "volume_24h": "180000",
                            "close_time": "2026-12-09T18:59:00Z",
                        },
                    ]
                )
            if "series_ticker=KXGDP" in url:
                return _kalshi_payload(
                    [
                        {
                            "ticker": "KXGDP-26Q4-T15",
                            "title": "Will **real GDP** increase by more than 1.5% in Q4 2026?",
                            "yes_bid_dollars": "0.8700",
                            "yes_ask_dollars": "0.8900",
                            "volume_24h": "95000",
                            "close_time": "2027-01-28T13:30:00Z",
                        }
                    ]
                )
            return _kalshi_payload([])
        return _poly_payload(
            [
                {
                    "slug": "fed-increase-25bps-dec-2026",
                    "question": p_title,
                    "outcomePrices": json.dumps([poly_yes, str(Decimal("1") - Decimal(poly_yes))]),
                    "volume24hr": "250000",
                    "endDate": "2026-12-10T00:00:00Z",
                },
                {
                    "slug": "unrelated-sports-match",
                    "question": "Will Team A win the weekend sports match?",
                    "outcomePrices": '["0.50", "0.50"]',
                    "volume24hr": "9999999",
                    "endDate": "2026-12-01T00:00:00Z",
                },
            ]
        )

    return _transport


class TestPr53MacroWeatherRadar(unittest.TestCase):
    def _http_json(
        self,
        base_url: str,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body_obj: dict | None = None,
    ) -> tuple[int, dict]:
        parts = urlsplit(base_url)
        conn = http.client.HTTPConnection(parts.hostname or "127.0.0.1", parts.port or 80, timeout=5)
        try:
            req_headers = dict(headers or {})
            raw_body: bytes | None = None
            if body_obj is not None:
                raw_body = json.dumps(body_obj).encode("utf-8")
                req_headers["Content-Type"] = "application/json"
            conn.request(method, path, body=raw_body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            return int(resp.status), json.loads(data)
        finally:
            conn.close()

    def test_url_pinning_blocks_ssrf_and_allows_only_read_only_kalshi_and_polymarket(self) -> None:
        ok_k = validate_macro_radar_url(
            "https://api.elections.kalshi.com/trade-api/v2/markets?status=open&series_ticker=KXFEDDECISION&limit=80"
        )
        self.assertTrue(ok_k.startswith("https://api.elections.kalshi.com/trade-api/v2/markets"))
        ok_p = validate_macro_radar_url(
            "https://gamma-api.polymarket.com/markets?active=true&closed=false&limit=50"
        )
        self.assertTrue(ok_p.startswith("https://gamma-api.polymarket.com/markets"))

        bad_urls = [
            "http://api.elections.kalshi.com/trade-api/v2/markets",
            "https://api.elections.kalshi.com/trade-api/v2/orders",
            "https://evil.example.com/trade-api/v2/markets",
            "https://127.0.0.1/markets",
            "https://169.254.169.254/latest/meta-data/",
            "https://gamma-api.polymarket.com:8443/markets",
            "https://user:pass@gamma-api.polymarket.com/markets",
        ]
        for bad in bad_urls:
            with self.assertRaises(ContractError):
                validate_macro_radar_url(bad)

    def test_kalshi_polymarket_parsing_bias_markdown_strip_and_schema_validation(self) -> None:
        t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
        radar = MacroWeatherRadar(
            transport=_make_stub_transport("0.9350", "0.9450"),
            clock=lambda: t0,
        )
        snap = radar.refresh(now=t0)
        assert_safe_ai_catalog_payload(snap)
        self.assertEqual(list(MACRO_VALIDATOR.iter_errors(snap)), [])
        self.assertIs(snap["read_only"], True)
        self.assertEqual(snap["enforcement_mode"], ENFORCEMENT_MODE_SHADOW)
        self.assertIs(snap["shadow_mode"], True)
        self.assertIs(snap["fresh"], True)
        self.assertEqual(snap["sources"]["kalshi"]["status"], "LIVE")
        self.assertEqual(snap["sources"]["polymarket"]["status"], "LIVE")
        titles = [c["title"] for c in snap["contracts"]]
        self.assertFalse(any("sports" in title.lower() for title in titles))
        self.assertIn("Will real GDP increase by more than 1.5% in Q4 2026?", titles)
        h0_row = next(c for c in snap["contracts"] if c["contract_id"] == "KXFEDDECISION-26DEC-H0")
        self.assertEqual(h0_row["usd_effect"], "NEUTRAL")
        self.assertEqual(snap["weather_level"], WEATHER_CLEAR)
        self.assertEqual(snap["advisory_action"], ADVISORY_NORMAL)
        self.assertEqual(snap["uncertainty_level"], UNCERTAINTY_CALM)
        self.assertEqual(snap["usd_bias"], BIAS_BULLISH_USD)

    def test_surprise_shock_10pct_storm_and_15pct_severe_storm_and_coin_flip_watch(self) -> None:
        t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
        state = {"k": "0.8000", "p": "0.8000", "now": t0}

        def _dyn_transport(url: str, timeout: float, max_bytes: int) -> bytes:
            return _make_stub_transport(state["k"], state["p"])(url, timeout, max_bytes)

        radar = MacroWeatherRadar(transport=_dyn_transport, clock=lambda: state["now"])
        s0 = radar.refresh(now=t0)
        self.assertEqual(s0["weather_level"], WEATHER_CLEAR)

        state["now"] = t0 + timedelta(minutes=5)
        state["k"] = "0.9150"
        s1 = radar.refresh(now=state["now"])
        self.assertEqual(list(MACRO_VALIDATOR.iter_errors(s1)), [])
        self.assertEqual(s1["weather_level"], WEATHER_STORM)
        self.assertEqual(s1["advisory_action"], ADVISORY_DIAL_SAFE_020)
        self.assertEqual(s1["recommended_risk_cap_bps"], 20)
        self.assertIs(s1["shock_active"], True)
        self.assertGreaterEqual(Decimal(s1["max_odds_jump_pct"]), Decimal("10.00"))

        state["now"] = t0 + timedelta(minutes=8)
        state["k"] = "0.9600"
        s2 = radar.refresh(now=state["now"])
        self.assertEqual(s2["weather_level"], WEATHER_SEVERE_STORM)
        self.assertEqual(s2["advisory_action"], ADVISORY_PAUSE_NEW_ENTRIES)
        self.assertEqual(s2["recommended_risk_cap_bps"], 0)
        self.assertGreaterEqual(len(s2["shock_events"]), 1)

        radar_cf = MacroWeatherRadar(
            transport=_make_stub_transport(
                "0.5000",
                "0.5100",
                title_k="Will the Federal Reserve cut rates at their next meeting?",
                title_p="Will the Fed decrease interest rates at their next meeting?",
            ),
            clock=lambda: t0,
        )
        scf = radar_cf.refresh(now=t0)
        self.assertEqual(list(MACRO_VALIDATOR.iter_errors(scf)), [])
        self.assertEqual(scf["weather_level"], WEATHER_WATCH)
        self.assertEqual(scf["uncertainty_level"], UNCERTAINTY_COIN_FLIP)
        self.assertEqual(scf["advisory_action"], ADVISORY_CAUTIOUS_SIZE)
        self.assertEqual(scf["recommended_risk_cap_bps"], 40)
        self.assertGreaterEqual(scf["coin_flip_count"], 2)

    def test_shadow_vs_active_guard_proposal_observation_and_trader_dial_capping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
            state = {"k": "0.8000", "p": "0.8000", "now": t0}

            def _dyn_transport(url: str, timeout: float, max_bytes: int) -> bytes:
                return _make_stub_transport(state["k"], state["p"])(url, timeout, max_bytes)

            radar = MacroWeatherRadar(transport=_dyn_transport, clock=lambda: state["now"])
            radar.refresh(now=t0)
            state["now"] = t0 + timedelta(minutes=4)
            state["k"] = "0.9200"
            radar.refresh(now=state["now"])

            obs_shadow = radar.observe_trade_proposal(symbol="USDJPY", side="BUY", now=state["now"])
            self.assertIs(obs_shadow["enforced"], False)
            self.assertIs(obs_shadow["pause_new_entries"], False)
            self.assertIsNone(obs_shadow["risk_cap_bps"])
            self.assertIs(obs_shadow["aligned_with_usd_bias"], True)

            obs_against = radar.observe_trade_proposal(symbol="EURUSD", side="BUY", now=state["now"])
            self.assertIs(obs_against["against_usd_bias"], True)
            snap_shadow = radar.snapshot(now=state["now"])
            self.assertEqual(snap_shadow["shadow_stats"]["proposals_observed"], 2)
            self.assertEqual(snap_shadow["shadow_stats"]["would_throttle_count"], 2)
            self.assertEqual(snap_shadow["shadow_stats"]["aligned_with_usd_bias"], 1)
            self.assertEqual(snap_shadow["shadow_stats"]["against_usd_bias"], 1)

            dial = AggressionDialStore(db_path=tmp_path / "dial.sqlite3")
            dial.set_master_risk_bps(60, actor="owner")
            valve = load_default_forex_valve_gate(peak_equity_store=PeakEquityStore(tmp_path / "peak.sqlite3"))
            router = DualShieldBrokerRouter(environ={}, valve_gate=valve)
            registry = FrontierModelRegistry(environ={})
            trader = AutonomousAiTrader(
                router=router,
                model_registry=registry,
                valve_gate=valve,
                aggression_dial=dial,
                macro_radar=radar,
                execution_gate=lambda _inv: None,
                clock=lambda: state["now"],
            )

            ts_shadow = trader.status_snapshot(now=state["now"])
            self.assertEqual(list(AI_TRADER_VALIDATOR.iter_errors(ts_shadow)), [])
            self.assertIn("macro_radar", ts_shadow)
            self.assertEqual(ts_shadow["macro_radar"]["weather_level"], WEATHER_STORM)
            self.assertIs(ts_shadow["macro_radar"]["shadow_mode"], True)
            self.assertGreaterEqual(int(ts_shadow["aggression_dial"]["effective_risk_bps"]), 60)

            radar.set_enforcement_mode(ENFORCEMENT_MODE_ACTIVE_GUARD, actor="owner")
            ts_active = trader.status_snapshot(now=state["now"])
            self.assertEqual(list(AI_TRADER_VALIDATOR.iter_errors(ts_active)), [])
            self.assertEqual(int(ts_active["aggression_dial"]["master_risk_bps"]), 60)
            self.assertEqual(int(ts_active["aggression_dial"]["effective_risk_bps"]), 20)
            self.assertEqual(ts_active["aggression_dial"]["effective_risk_pct"], "0.20")
            self.assertIn("Macro Weather Radar STORM", ts_active["aggression_dial"]["ai_discretion_reason"])

            state["now"] = t0 + timedelta(minutes=6)
            state["k"] = "0.9700"
            radar.refresh(now=state["now"])
            obs_severe = radar.observe_trade_proposal(symbol="EURUSD", side="SELL", now=state["now"])
            self.assertIs(obs_severe["enforced"], True)
            self.assertIs(obs_severe["pause_new_entries"], True)
            self.assertEqual(obs_severe["risk_cap_bps"], 0)

    def test_cockpit_http_owner_vs_device_auth_cooldown_and_sse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
            radar = MacroWeatherRadar(
                transport=_make_stub_transport("0.9350", "0.9450"),
                clock=lambda: t0,
            )
            radar.refresh(now=t0)

            srv = LoopbackCockpitServer(
                repo_root=REPO_ROOT,
                host="127.0.0.1",
                port=0,
                emergency_port=0,
                macro_radar=radar,
                token_file=str(tmp_path / ".cockpit_token"),
            )
            srv.start()
            try:
                base = srv.base_url
                owner_hdrs = {"Authorization": f"Bearer {srv.auth_token}"}

                # 1. Unauthenticated GET rejected with 401
                st_unauth, _ = self._http_json(base, "GET", "/api/macro-radar")
                self.assertEqual(st_unauth, 401)

                # 2. Owner GET returns 200 + strict schema + owner_controls_allowed=True
                st_get, doc = self._http_json(base, "GET", "/api/macro-radar", headers=owner_hdrs)
                self.assertEqual(st_get, 200)
                self.assertEqual(list(MACRO_VALIDATOR.iter_errors(doc)), [])
                self.assertIs(doc["owner_controls_allowed"], True)
                self.assertEqual(doc["enforcement_mode"], ENFORCEMENT_MODE_SHADOW)

                # 3. Owner POST SET_MODE -> ACTIVE_GUARD succeeds
                st_m, res_m = self._http_json(
                    base,
                    "POST",
                    "/api/macro-radar",
                    headers=owner_hdrs,
                    body_obj={"action": "SET_MODE", "enforcement_mode": "ACTIVE_GUARD"},
                )
                self.assertEqual(st_m, 200)
                self.assertIs(res_m["ok"], True)
                self.assertEqual(res_m["macro_radar"]["enforcement_mode"], ENFORCEMENT_MODE_ACTIVE_GUARD)

                # 4. Owner POST extra unknown field rejected with 400
                st_bad, _ = self._http_json(
                    base,
                    "POST",
                    "/api/macro-radar",
                    headers=owner_hdrs,
                    body_obj={"action": "SET_MODE", "enforcement_mode": "SHADOW", "inject": True},
                )
                self.assertEqual(st_bad, 400)

                # 5. Owner POST REFRESH_NOW succeeds first time, then 429 on immediate repeat
                st_r1, _ = self._http_json(
                    base,
                    "POST",
                    "/api/macro-radar",
                    headers=owner_hdrs,
                    body_obj={"action": "REFRESH_NOW"},
                )
                self.assertEqual(st_r1, 200)
                st_r2, _ = self._http_json(
                    base,
                    "POST",
                    "/api/macro-radar",
                    headers=owner_hdrs,
                    body_obj={"action": "REFRESH_NOW"},
                )
                self.assertEqual(st_r2, 429)

                # 6. Paired device can GET (owner_controls_allowed=False) but POST returns 403
                st_pc, pc_doc = self._http_json(base, "POST", "/api/pair-code", headers=owner_hdrs, body_obj={})
                self.assertEqual(st_pc, 200)
                st_ex, ex_doc = self._http_json(
                    base,
                    "POST",
                    "/api/pair-exchange",
                    body_obj={"pair_code": pc_doc["pair_code"]},
                )
                self.assertEqual(st_ex, 200)
                dev_hdrs = {"Authorization": f"Bearer {ex_doc['session_token']}"}

                st_dg, dev_doc = self._http_json(base, "GET", "/api/macro-radar", headers=dev_hdrs)
                self.assertEqual(st_dg, 200)
                self.assertIs(dev_doc["owner_controls_allowed"], False)

                st_dp, _ = self._http_json(
                    base,
                    "POST",
                    "/api/macro-radar",
                    headers=dev_hdrs,
                    body_obj={"action": "SET_MODE", "enforcement_mode": "SHADOW"},
                )
                self.assertEqual(st_dp, 403)

                # 7. Owner POST SET_ENABLED toggle
                for en_val in (False, True):
                    st_en, res_en = self._http_json(
                        base,
                        "POST",
                        "/api/macro-radar",
                        headers=owner_hdrs,
                        body_obj={"action": "SET_ENABLED", "enabled": en_val},
                    )
                    self.assertEqual(st_en, 200)
                    self.assertIs(res_en["macro_radar"]["enabled"], en_val)

                # 8. SSE /api/market-events emits event: macro_radar
                parts = urlsplit(base)
                conn = http.client.HTTPConnection(parts.hostname or "127.0.0.1", parts.port or 80, timeout=5)
                saw_macro_sse = False
                try:
                    conn.request("GET", "/api/market-events", headers={**owner_hdrs, "Accept": "text/event-stream"})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    for _ in range(40):
                        line = resp.readline().decode("utf-8", errors="replace")
                        if line.strip() == "event: macro_radar":
                            data_line = resp.readline().decode("utf-8", errors="replace")
                            self.assertTrue(data_line.startswith("data: "))
                            sse_doc = json.loads(data_line[6:])
                            self.assertEqual(list(MACRO_VALIDATOR.iter_errors(sse_doc)), [])
                            saw_macro_sse = True
                            break
                finally:
                    conn.close()
                self.assertIs(saw_macro_sse, True)

                # 9. Dovish bias sanity check
                radar_dov = MacroWeatherRadar(
                    transport=_make_stub_transport(
                        "0.8800",
                        "0.8600",
                        title_k="Will the Federal Reserve cut rates at their December 2026 meeting?",
                        title_p="Will the Fed decrease interest rates by 25 bps after the December 2026 meeting?",
                    ),
                    clock=lambda: t0,
                )
                sdov = radar_dov.refresh(now=t0)
                self.assertEqual(sdov["usd_bias"], BIAS_BEARISH_USD)
            finally:
                srv.stop()


    def test_ai_usage_blinking_beacon_tracks_real_usage_and_expires_after_window(self) -> None:
        t0 = datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc)
        clock_state = {"now": t0}
        radar = MacroWeatherRadar(
            transport=_make_stub_transport("0.9350", "0.9450"),
            active_usage_window_seconds=45,
            clock=lambda: clock_state["now"],
        )
        # Before refresh: cannot falsely claim actively_using
        self.assertIs(radar.record_ai_usage(usage_kind="MARKET_SCAN_WEATHER", symbol="EURUSD", now=t0), False)
        s_init = radar.snapshot(now=t0)
        self.assertEqual(list(MACRO_VALIDATOR.iter_errors(s_init)), [])
        self.assertIs(s_init["ai_usage"]["actively_using"], False)
        self.assertEqual(s_init["ai_usage"]["total_uses"], 0)

        # After refresh, still False until AI actually reads/uses it
        s_ref = radar.refresh(now=t0)
        self.assertIs(s_ref["ai_usage"]["actively_using"], False)

        # AI uses Kalshi & Polymarket for market scan + model analysis + Voice Explainer
        self.assertIs(radar.record_ai_usage(usage_kind="MARKET_SCAN_WEATHER", symbol="EURUSD", now=t0 + timedelta(seconds=2)), True)
        self.assertIs(radar.record_ai_usage(usage_kind="AI_MODEL_ANALYSIS", symbol="XAUUSD", now=t0 + timedelta(seconds=5)), True)
        self.assertIs(radar.record_ai_usage(usage_kind="VOICE_EXPLAINER", now=t0 + timedelta(seconds=7)), True)
        s_act = radar.snapshot(now=t0 + timedelta(seconds=10))
        self.assertEqual(list(MACRO_VALIDATOR.iter_errors(s_act)), [])
        self.assertIs(s_act["ai_usage"]["actively_using"], True)
        self.assertEqual(s_act["ai_usage"]["total_uses"], 3)
        self.assertEqual(s_act["ai_usage"]["prompt_injections_count"], 1)
        self.assertEqual(s_act["ai_usage"]["explainer_reads_count"], 1)
        self.assertEqual(s_act["ai_usage"]["seconds_since_last_use"], 3)
        self.assertEqual(s_act["ai_usage"]["last_usage_kind"], "VOICE_EXPLAINER")

        # After 46 seconds with no new AI usage: blinking beacon honestly turns OFF
        s_exp = radar.snapshot(now=t0 + timedelta(seconds=54))
        self.assertIs(s_exp["ai_usage"]["actively_using"], False)
        self.assertEqual(s_exp["ai_usage"]["seconds_since_last_use"], 47)

        # When disabled by owner: blinking beacon stays OFF even within window
        radar.record_ai_usage(usage_kind="AI_MODEL_ANALYSIS", symbol="NAS100", now=t0 + timedelta(seconds=55))
        radar.set_enabled(False, actor="owner")
        s_off = radar.snapshot(now=t0 + timedelta(seconds=56))
        self.assertIs(s_off["ai_usage"]["actively_using"], False)

if __name__ == "__main__":
    unittest.main()
