"""PR #60 / Stage 3 tests: Read-Only Advisory Wave R9 Forex Chart Eye + Bit-for-Bit ForexMetaValveGate Immutability."""

from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import unittest
import urllib.parse

from cas_forex_revamp.composition.live_cockpit_server import LoopbackCockpitServer
from cas_forex_revamp.composition.wave_r9_chart_eye import (
    WAVE_R9_CHART_EYE_SCHEMA,
    WAVE_R9_REGIMES,
    WaveR9AdvisoryChartEye,
    classify_candles_advisory,
)
from cas_forex_revamp.valve.tks_meta_valve_controller import load_default_forex_valve_gate

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_VALVE_PY_SHA256 = "7ec13bde5df67790260c1812f033165996d14f648ed9ca6f3198a3146097d80f"
EXPECTED_VALVE_WEIGHTS_SHA256 = "c9f4820fa20aff573e39ebf4dd14ad5f198f043f3a1fb314fd2cd6836c66c70d"


def _make_trend_candles() -> list[dict[str, float]]:
    out = []
    px = 1.1000
    for _ in range(30):
        o = px
        c = px + 0.0005
        out.append({"open": o, "high": c + 0.0001, "low": o - 0.0001, "close": c})
        px = c
    return out


def _make_squeeze_candles() -> list[dict[str, float]]:
    out = []
    for i in range(20):
        base = 1.1000 + (0.0030 if i % 2 == 0 else -0.0030)
        out.append({"open": base, "high": base + 0.0020, "low": base - 0.0020, "close": base + 0.0005})
    for i in range(12):
        base = 1.1000 + (0.00005 if i % 2 == 0 else -0.00005)
        out.append({"open": base, "high": base + 0.00008, "low": base - 0.00008, "close": base})
    return out


def _make_sweep_candles() -> list[dict[str, float]]:
    out = [{"open": 1.1000, "high": 1.1010, "low": 1.0990, "close": 1.1002} for _ in range(25)]
    out.append({"open": 1.1002, "high": 1.1055, "low": 1.0998, "close": 1.1001})
    out.append({"open": 1.1001, "high": 1.1008, "low": 1.0995, "close": 1.0998})
    return out


def _http_req(url: str, *, method: str = "GET", token: str | None = None) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", int(parsed.port or 80), timeout=5)
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    conn.request(method, path, headers=headers)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


class WaveR9AdvisoryChartEyeTests(unittest.TestCase):
    def test_forex_meta_valve_gate_bit_for_bit_immutable(self) -> None:
        valve_py_sha = hashlib.sha256((REPO_ROOT / "src/cas_forex_revamp/valve/tks_meta_valve_controller.py").read_bytes()).hexdigest()
        valve_wt_sha = hashlib.sha256((REPO_ROOT / "src/cas_forex_revamp/valve/tks_meta_valve_forex_weights_v1.json").read_bytes()).hexdigest()
        self.assertEqual(valve_py_sha, EXPECTED_VALVE_PY_SHA256)
        self.assertEqual(valve_wt_sha, EXPECTED_VALVE_WEIGHTS_SHA256)

        gate = load_default_forex_valve_gate()
        sha_before = gate.weights_sha256
        eye = WaveR9AdvisoryChartEye()
        snap = eye.snapshot(market_snapshot={"pairs": {"EURUSD": {"candles_m5": _make_trend_candles()}}})
        self.assertTrue(snap["advisory_only"])
        self.assertFalse(snap["live_order_execution_enabled"])
        self.assertEqual(snap["trading_authority"], "NONE")
        self.assertFalse(snap["can_mutate_valve"])
        self.assertTrue(snap["forex_meta_valve_gate_untouched"])
        self.assertEqual(gate.weights_sha256, sha_before)

    def test_regimes_and_fail_safe_standby(self) -> None:
        r_trend = classify_candles_advisory(_make_trend_candles(), symbol="EURUSD", timeframe="M5")
        self.assertEqual(r_trend["regime"], "CLEAN_TREND_CHANNEL")
        self.assertEqual(r_trend["status"], "ACTIVE_ADVISORY")
        self.assertGreaterEqual(len(r_trend["top_cas56_axes"]), 4)

        r_sq = classify_candles_advisory(_make_squeeze_candles(), symbol="GBPUSD", timeframe="M5")
        self.assertEqual(r_sq["regime"], "BOLLINGER_SQUEEZE_COIL")

        r_sw = classify_candles_advisory(_make_sweep_candles(), symbol="USDJPY", timeframe="M5")
        self.assertEqual(r_sw["regime"], "STOP_HUNT_LIQUIDITY_SWEEP")
        self.assertIn(r_sw["regime"], WAVE_R9_REGIMES)

        r_empty = classify_candles_advisory([], symbol="EURUSD", timeframe="M5")
        self.assertEqual(r_empty["status"], "STANDBY")
        self.assertEqual(r_empty["regime"], "UNOBSERVED")

    def test_authenticated_get_only_cockpit_endpoint(self) -> None:
        token = "cas_test_wave_r9_token_0123456789abcdef0123456789abcdef"
        server = LoopbackCockpitServer(
            repo_root=REPO_ROOT,
            host="127.0.0.1",
            port=0,
            auth_token=token,
            market_stream_reader=lambda: {"pairs": {"EURUSD": {"candles_m5": _make_trend_candles()}}},
        )
        server.start()
        try:
            url = f"{server.base_url}/api/wave-r9-chart-eye?symbol=EURUSD&timeframe=M5"
            st_unauth, _ = _http_req(url, method="GET", token=None)
            self.assertEqual(st_unauth, 401)

            st_ok, raw = _http_req(url, method="GET", token=token)
            self.assertEqual(st_ok, 200)
            payload = json.loads(raw.decode("utf-8"))
            self.assertEqual(payload["schema"], WAVE_R9_CHART_EYE_SCHEMA)
            self.assertTrue(payload["advisory_only"])
            self.assertFalse(payload["live_order_execution_enabled"])
            self.assertEqual(payload["trading_authority"], "NONE")
            self.assertEqual(payload["active_regime"], "CLEAN_TREND_CHANNEL")
            self.assertEqual(payload["validated_wave_r9_proof"]["macro_f1"], "1.000000")
            def _assert_no_floats(v):
                self.assertFalse(isinstance(v, float), f"Unexpected float in cockpit JSON: {v!r}")
                if isinstance(v, dict):
                    for val in v.values():
                        _assert_no_floats(val)
                elif isinstance(v, list):
                    for val in v:
                        _assert_no_floats(val)
            _assert_no_floats(payload)

            st_post, _ = _http_req(url, method="POST", token=token)
            self.assertIn(st_post, (403, 404, 405))
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
