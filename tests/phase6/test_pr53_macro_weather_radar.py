"""PR #53 tests: Phase 1 Read-Only Kalshi & Polymarket Macro Weather Radar."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import urllib.error
import urllib.request

from jsonschema import Draft202012Validator
import pytest

from cas_forex_revamp.valve.aggression_dial import AggressionDialStore
from cas_forex_revamp.composition.autonomous_trader import AutonomousAiTrader
from cas_forex_revamp.composition.live_cockpit_server import (
    LoopbackCockpitServer,
    assert_safe_ai_catalog_payload,
)
from cas_forex_revamp.contracts import ContractError
from cas_forex_revamp.operator.frontier_backends import FrontierModelRegistry
from cas_forex_revamp.valve.tks_meta_valve_controller import PeakEquityStore, load_default_forex_valve_gate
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


def test_pr53_url_pinning_blocks_ssrf_and_allows_only_read_only_kalshi_and_polymarket() -> None:
    ok_k = validate_macro_radar_url(
        "https://api.elections.kalshi.com/trade-api/v2/markets?status=open&series_ticker=KXFEDDECISION&limit=80"
    )
    assert ok_k.startswith("https://api.elections.kalshi.com/trade-api/v2/markets")
    ok_p = validate_macro_radar_url(
        "https://gamma-api.polymarket.com/markets?active=true&closed=false&limit=50"
    )
    assert ok_p.startswith("https://gamma-api.polymarket.com/markets")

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
        with pytest.raises(ContractError):
            validate_macro_radar_url(bad)


def test_pr53_kalshi_polymarket_parsing_bias_markdown_strip_and_schema_validation() -> None:
    t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
    radar = MacroWeatherRadar(
        transport=_make_stub_transport("0.9350", "0.9450"),
        clock=lambda: t0,
    )
    snap = radar.refresh(now=t0)
    assert_safe_ai_catalog_payload(snap)
    assert list(MACRO_VALIDATOR.iter_errors(snap)) == []
    assert snap["read_only"] is True
    assert snap["enforcement_mode"] == ENFORCEMENT_MODE_SHADOW
    assert snap["shadow_mode"] is True
    assert snap["fresh"] is True
    assert snap["sources"]["kalshi"]["status"] == "LIVE"
    assert snap["sources"]["polymarket"]["status"] == "LIVE"
    # Unrelated sports contract filtered out, markdown ** stripped from GDP title, 0bps hold is NEUTRAL
    titles = [c["title"] for c in snap["contracts"]]
    assert not any("sports" in title.lower() for title in titles)
    assert any("Will real GDP increase by more than 1.5% in Q4 2026?" == title for title in titles)
    h0_row = next(c for c in snap["contracts"] if c["contract_id"] == "KXFEDDECISION-26DEC-H0")
    assert h0_row["usd_effect"] == "NEUTRAL"
    assert snap["weather_level"] == WEATHER_CLEAR
    assert snap["advisory_action"] == ADVISORY_NORMAL
    assert snap["uncertainty_level"] == UNCERTAINTY_CALM
    assert snap["usd_bias"] == BIAS_BULLISH_USD


def test_pr53_surprise_shock_10pct_storm_and_15pct_severe_storm_and_coin_flip_watch() -> None:
    t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
    state = {"k": "0.8000", "p": "0.8000", "now": t0}

    def _dyn_transport(url: str, timeout: float, max_bytes: int) -> bytes:
        return _make_stub_transport(state["k"], state["p"])(url, timeout, max_bytes)

    radar = MacroWeatherRadar(transport=_dyn_transport, clock=lambda: state["now"])
    s0 = radar.refresh(now=t0)
    assert s0["weather_level"] == WEATHER_CLEAR

    # 11.50% jump within 5 minutes -> STORM -> DIAL_SAFE_020 (20 bps)
    state["now"] = t0 + timedelta(minutes=5)
    state["k"] = "0.9150"
    s1 = radar.refresh(now=state["now"])
    assert list(MACRO_VALIDATOR.iter_errors(s1)) == []
    assert s1["weather_level"] == WEATHER_STORM
    assert s1["advisory_action"] == ADVISORY_DIAL_SAFE_020
    assert s1["recommended_risk_cap_bps"] == 20
    assert s1["shock_active"] is True
    assert Decimal(s1["max_odds_jump_pct"]) >= Decimal("10.00")

    # 16.00% jump within 8 minutes -> SEVERE_STORM -> PAUSE_NEW_ENTRIES (0 bps)
    state["now"] = t0 + timedelta(minutes=8)
    state["k"] = "0.9600"
    s2 = radar.refresh(now=state["now"])
    assert s2["weather_level"] == WEATHER_SEVERE_STORM
    assert s2["advisory_action"] == ADVISORY_PAUSE_NEW_ENTRIES
    assert s2["recommended_risk_cap_bps"] == 0
    assert len(s2["shock_events"]) >= 1

    # Fresh coin-flip radar (50/50 split) -> WATCH -> CAUTIOUS_SIZE (40 bps)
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
    assert list(MACRO_VALIDATOR.iter_errors(scf)) == []
    assert scf["weather_level"] == WEATHER_WATCH
    assert scf["uncertainty_level"] == UNCERTAINTY_COIN_FLIP
    assert scf["advisory_action"] == ADVISORY_CAUTIOUS_SIZE
    assert scf["recommended_risk_cap_bps"] == 40
    assert scf["coin_flip_count"] >= 2


def test_pr53_shadow_vs_active_guard_proposal_observation_and_trader_dial_capping(tmp_path: Path) -> None:
    t0 = datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc)
    state = {"k": "0.8000", "p": "0.8000", "now": t0}

    def _dyn_transport(url: str, timeout: float, max_bytes: int) -> bytes:
        return _make_stub_transport(state["k"], state["p"])(url, timeout, max_bytes)

    radar = MacroWeatherRadar(transport=_dyn_transport, clock=lambda: state["now"])
    radar.refresh(now=t0)
    # Trigger STORM (+12.00% jump)
    state["now"] = t0 + timedelta(minutes=4)
    state["k"] = "0.9200"
    radar.refresh(now=state["now"])

    # In default SHADOW mode: observes proposal, increments would_throttle & aligned_with_usd_bias, does NOT enforce!
    obs_shadow = radar.observe_trade_proposal(symbol="USDJPY", side="BUY", now=state["now"])
    assert obs_shadow["enforced"] is False
    assert obs_shadow["pause_new_entries"] is False
    assert obs_shadow["risk_cap_bps"] is None
    assert obs_shadow["aligned_with_usd_bias"] is True

    # Against USD bias (BUY EURUSD when BULLISH_USD)
    obs_against = radar.observe_trade_proposal(symbol="EURUSD", side="BUY", now=state["now"])
    assert obs_against["against_usd_bias"] is True
    snap_shadow = radar.snapshot(now=state["now"])
    assert snap_shadow["shadow_stats"]["proposals_observed"] == 2
    assert snap_shadow["shadow_stats"]["would_throttle_count"] == 2
    assert snap_shadow["shadow_stats"]["aligned_with_usd_bias"] == 1
    assert snap_shadow["shadow_stats"]["against_usd_bias"] == 1

    # Wire into AutonomousAiTrader + AggressionDialStore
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

    # In SHADOW mode: dial effective risk stays at normal 0.60%+ (NOT capped to 0.20%)
    ts_shadow = trader.status_snapshot(now=state["now"])
    assert list(AI_TRADER_VALIDATOR.iter_errors(ts_shadow)) == []
    assert "macro_radar" in ts_shadow
    assert ts_shadow["macro_radar"]["weather_level"] == WEATHER_STORM
    assert ts_shadow["macro_radar"]["shadow_mode"] is True
    assert int(ts_shadow["aggression_dial"]["effective_risk_bps"]) >= 60

    # Switch to ACTIVE_GUARD: STORM automatically caps effective risk down to Safe 0.20% (20 bps) while keeping master slider at 0.60%!
    radar.set_enforcement_mode(ENFORCEMENT_MODE_ACTIVE_GUARD, actor="owner")
    ts_active = trader.status_snapshot(now=state["now"])
    assert list(AI_TRADER_VALIDATOR.iter_errors(ts_active)) == []
    assert int(ts_active["aggression_dial"]["master_risk_bps"]) == 60
    assert int(ts_active["aggression_dial"]["effective_risk_bps"]) == 20
    assert ts_active["aggression_dial"]["effective_risk_pct"] == "0.20"
    assert "Macro Weather Radar STORM" in ts_active["aggression_dial"]["ai_discretion_reason"]

    # Switch to SEVERE_STORM (+17% jump): ACTIVE_GUARD directive pauses new entries!
    state["now"] = t0 + timedelta(minutes=6)
    state["k"] = "0.9700"
    radar.refresh(now=state["now"])
    obs_severe = radar.observe_trade_proposal(symbol="EURUSD", side="SELL", now=state["now"])
    assert obs_severe["enforced"] is True
    assert obs_severe["pause_new_entries"] is True
    assert obs_severe["risk_cap_bps"] == 0


def test_pr53_cockpit_http_owner_vs_device_auth_cooldown_and_sse(tmp_path: Path) -> None:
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
        owner_tok = srv.auth_token

        # 1. Unauthenticated GET rejected with 401
        with pytest.raises(urllib.error.HTTPError) as exc_unauth:
            urllib.request.urlopen(f"{base}/api/macro-radar", timeout=5)
        assert exc_unauth.value.code == 401

        # 2. Owner GET returns 200 + strict schema + owner_controls_allowed=True
        req_get = urllib.request.Request(
            f"{base}/api/macro-radar",
            headers={"Authorization": f"Bearer {owner_tok}"},
        )
        with urllib.request.urlopen(req_get, timeout=5) as resp:
            assert resp.status == 200
            doc = json.loads(resp.read().decode("utf-8"))
        assert list(MACRO_VALIDATOR.iter_errors(doc)) == []
        assert doc["owner_controls_allowed"] is True
        assert doc["enforcement_mode"] == ENFORCEMENT_MODE_SHADOW

        # 3. Owner POST SET_MODE -> ACTIVE_GUARD succeeds
        req_mode = urllib.request.Request(
            f"{base}/api/macro-radar",
            method="POST",
            data=json.dumps({"action": "SET_MODE", "enforcement_mode": "ACTIVE_GUARD"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req_mode, timeout=5) as resp:
            assert resp.status == 200
            res_m = json.loads(resp.read().decode("utf-8"))
        assert res_m["ok"] is True
        assert res_m["macro_radar"]["enforcement_mode"] == ENFORCEMENT_MODE_ACTIVE_GUARD

        # 4. Owner POST extra unknown field rejected with 400
        req_bad = urllib.request.Request(
            f"{base}/api/macro-radar",
            method="POST",
            data=json.dumps({"action": "SET_MODE", "enforcement_mode": "SHADOW", "inject": True}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/json",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_bad:
            urllib.request.urlopen(req_bad, timeout=5)
        assert exc_bad.value.code == 400

        # 5. Owner POST REFRESH_NOW succeeds first time, then 429 on immediate repeat (10s cooldown)
        req_ref1 = urllib.request.Request(
            f"{base}/api/macro-radar",
            method="POST",
            data=json.dumps({"action": "REFRESH_NOW"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req_ref1, timeout=5) as resp:
            assert resp.status == 200
        req_ref2 = urllib.request.Request(
            f"{base}/api/macro-radar",
            method="POST",
            data=json.dumps({"action": "REFRESH_NOW"}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {owner_tok}",
                "Content-Type": "application/json",
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_cd:
            urllib.request.urlopen(req_ref2, timeout=5)
        assert exc_cd.value.code == 429

        # 6. Paired device can GET (owner_controls_allowed=False) but POST returns 403
        req_pc = urllib.request.Request(
            f"{base}/api/pair-code",
            method="POST",
            data=b"{}",
            headers={"Authorization": f"Bearer {owner_tok}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_pc, timeout=5) as resp:
            pair_code = json.loads(resp.read().decode("utf-8"))["pair_code"]
        req_ex = urllib.request.Request(
            f"{base}/api/pair-exchange",
            method="POST",
            data=json.dumps({"pair_code": pair_code}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_ex, timeout=5) as resp:
            dev_ex = json.loads(resp.read().decode("utf-8"))
            dev_tok = dev_ex["session_token"]

        req_dev_get = urllib.request.Request(
            f"{base}/api/macro-radar",
            headers={"Authorization": f"Bearer {dev_tok}"},
        )
        with urllib.request.urlopen(req_dev_get, timeout=5) as resp:
            assert resp.status == 200
            dev_doc = json.loads(resp.read().decode("utf-8"))
        assert dev_doc["owner_controls_allowed"] is False

        req_dev_post = urllib.request.Request(
            f"{base}/api/macro-radar",
            method="POST",
            data=json.dumps({"action": "SET_MODE", "enforcement_mode": "SHADOW"}).encode("utf-8"),
            headers={"Authorization": f"Bearer {dev_tok}", "Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_403:
            urllib.request.urlopen(req_dev_post, timeout=5)
        assert exc_403.value.code == 403

        # 6b. Owner POST SET_ENABLED -> False and back to True
        for en_val in (False, True):
            req_en = urllib.request.Request(
                f"{base}/api/macro-radar",
                method="POST",
                data=json.dumps({"action": "SET_ENABLED", "enabled": en_val}).encode("utf-8"),
                headers={"Authorization": f"Bearer {owner_tok}", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req_en, timeout=5) as resp:
                assert resp.status == 200
                res_en = json.loads(resp.read().decode("utf-8"))
            assert res_en["macro_radar"]["enabled"] is en_val

        # 6c. SSE /api/market-events emits event: macro_radar
        req_sse = urllib.request.Request(
            f"{base}/api/market-events",
            headers={"Authorization": f"Bearer {owner_tok}", "Accept": "text/event-stream"},
        )
        saw_macro_sse = False
        with urllib.request.urlopen(req_sse, timeout=5) as resp:
            for _ in range(40):
                line = resp.readline().decode("utf-8", errors="replace")
                if line.strip() == "event: macro_radar":
                    data_line = resp.readline().decode("utf-8", errors="replace")
                    assert data_line.startswith("data: ")
                    sse_doc = json.loads(data_line[6:])
                    assert list(MACRO_VALIDATOR.iter_errors(sse_doc)) == []
                    saw_macro_sse = True
                    break
        assert saw_macro_sse is True

        # 7. Dovish bias sanity check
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
        assert sdov["usd_bias"] == BIAS_BEARISH_USD
    finally:
        srv.stop()
