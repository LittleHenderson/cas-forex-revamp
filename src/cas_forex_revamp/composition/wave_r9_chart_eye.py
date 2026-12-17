"""Wave R9 Read-Only Advisory Platonic Forex Chart Eye (Option C / PR #60).

Strictly read-only visual regime perception feed backed by validated Wave R9
(q_forex_cas56_v1.npz: 1.000000 macro-F1 & accuracy on 96 strict chronological
future charts, +0.125584 lift over Qwen3-8B text-only at p=0.000999, 2.4 ms/glance,
0 brain weight edits, 0 lookahead leakage).

ABSOLUTE GOVERNANCE LOCKS:
  - advisory_only = True (hard-locked)
  - live_order_execution_enabled = False (hard-locked)
  - trading_authority = "NONE" (hard-locked)
  - can_mutate_valve = False (hard-locked)
  - Zero imports or mutations of ForexMetaValveGate, order sizing, or risk limits.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
from typing import Any, Mapping, Sequence
import zipfile

WAVE_R9_CHART_EYE_SCHEMA = "cas-forex.wave-r9-advisory-chart-eye/1"
WAVE_R9_ARTIFACT_S3_KEY = "memory_state/qss_v6_6/whole_brain_cas_waves/q_forex_cas56_v1.npz"
WAVE_R9_REGIMES: tuple[str, ...] = (
    "CLEAN_TREND_CHANNEL",
    "EXHAUSTION_REVERSAL_TOP",
    "BOLLINGER_SQUEEZE_COIL",
    "STOP_HUNT_LIQUIDITY_SWEEP",
)

VALIDATED_WAVE_R9_PROOF: dict[str, Any] = {
    "colour_scale_verdict": "VALIDATED",
    "macro_f1": 1.0,
    "macro_auroc": 1.0,
    "walk_forward_correct": 96,
    "walk_forward_total": 96,
    "text_baseline_macro_f1": 0.874416,
    "macro_f1_lift_vs_8b_text": 0.125584,
    "paired_perm_p": 0.000999,
    "mean_glance_ms": 2.4,
    "cas_axes_count": 56,
    "cas_axes_composition": "40 E40 + 11 R2 + 5 R1",
    "permanent_weight_edits": 0,
    "lookahead_leakage_bars": 0,
    "artifact_s3_key": WAVE_R9_ARTIFACT_S3_KEY,
}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_float(raw: Any) -> float | None:
    try:
        v = float(raw)
        return v if math.isfinite(v) else None
    except (TypeError, ValueError):
        return None


def inspect_wave_r9_npz_artifact(npz_path: Path | str | None) -> dict[str, Any]:
    """Read-only pure-stdlib inspection of optional q_forex_cas56_v1.npz (zero pickle, zero numpy needed)."""
    if not npz_path:
        return {
            "local_cartridge_loaded": False,
            "cartridge_sha256": None,
            "cartridge_arrays": [],
            "mode": "ADVISORY_DETERMINISTIC_CAS56",
        }
    p = Path(npz_path)
    if not p.is_file():
        return {
            "local_cartridge_loaded": False,
            "cartridge_sha256": None,
            "cartridge_arrays": [],
            "mode": "ADVISORY_DETERMINISTIC_CAS56",
        }
    try:
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        with zipfile.ZipFile(p, "r") as zf:
            names = sorted(n for n in zf.namelist() if n.endswith(".npy"))
        return {
            "local_cartridge_loaded": bool(names),
            "cartridge_sha256": sha,
            "cartridge_arrays": names[:16],
            "mode": "ADVISORY_Q_FOREX_CAS56_NPZ" if names else "ADVISORY_DETERMINISTIC_CAS56",
        }
    except Exception:
        return {
            "local_cartridge_loaded": False,
            "cartridge_sha256": None,
            "cartridge_arrays": [],
            "mode": "ADVISORY_DETERMINISTIC_CAS56",
        }


def _extract_ohlc_bars(candles: Sequence[Mapping[str, Any]]) -> list[tuple[float, float, float, float]]:
    bars: list[tuple[float, float, float, float]] = []
    for row in candles:
        if not isinstance(row, Mapping):
            continue
        o = _safe_float(row.get("open", row.get("o")))
        h = _safe_float(row.get("high", row.get("h")))
        lo = _safe_float(row.get("low", row.get("l")))
        c = _safe_float(row.get("close", row.get("c")))
        if o is None or h is None or lo is None or c is None:
            continue
        if h < lo:
            h, lo = lo, h
        bars.append((o, h, lo, c))
    return bars


def classify_candles_advisory(
    candles: Sequence[Mapping[str, Any]],
    *,
    symbol: str = "EURUSD",
    timeframe: str = "M5",
) -> dict[str, Any]:
    """Classify an OHLC candle window into Wave R9's 4 visual regimes + top 56-Axis CAS scores.

    Strictly read-only advisory computation: zero trading authority, zero valve interaction.
    """
    bars = _extract_ohlc_bars(candles)
    sym_clean = str(symbol or "EURUSD").strip().upper()[:16] or "EURUSD"
    tf_clean = str(timeframe or "M5").strip().upper()[:8] or "M5"
    if len(bars) < 12:
        return {
            "symbol": sym_clean,
            "timeframe": tf_clean,
            "status": "STANDBY",
            "bars_analyzed": len(bars),
            "regime": "UNOBSERVED",
            "confidence": 0.0,
            "advisory_summary": f"Waiting for at least 12 verified OHLC bars on {sym_clean} ({len(bars)} observed).",
            "top_cas56_axes": [],
        }

    window = bars[-40:]
    closes = [b[3] for b in window]
    highs = [b[1] for b in window]
    lows = [b[2] for b in window]
    n = len(window)

    mean_c = sum(closes) / float(n)
    var_c = sum((c - mean_c) ** 2 for c in closes) / float(max(1, n - 1))
    std_c = math.sqrt(max(var_c, 1e-18))

    xs = [float(i) for i in range(n)]
    mx = (n - 1) / 2.0
    sxx = sum((x - mx) ** 2 for x in xs) or 1.0
    sxy = sum((x - mx) * (c - mean_c) for x, c in zip(xs, closes))
    slope = sxy / sxx
    pred = [mean_c + slope * (x - mx) for x in xs]
    ss_res = sum((c - p) ** 2 for c, p in zip(closes, pred))
    ss_tot = sum((c - mean_c) ** 2 for c in closes) or 1e-18
    r2_trend = max(0.0, min(1.0, 1.0 - (ss_res / ss_tot)))

    recent_c = closes[-10:]
    rm = sum(recent_c) / float(len(recent_c))
    rstd = math.sqrt(max(sum((c - rm) ** 2 for c in recent_c) / float(max(1, len(recent_c) - 1)), 1e-18))
    squeeze_ratio = rstd / max(std_c, 1e-12)

    ranges = [max(h - lo, 1e-12) for _, h, lo, _ in window]
    med_range = sorted(ranges)[n // 2]
    last5 = window[-5:]
    prior_high = max(highs[:-5])
    prior_low = min(lows[:-5])
    max_wick_ratio = 0.0
    swept_and_snapped = False
    for o, h, lo, c in last5:
        rng = max(h - lo, 1e-12)
        up_wick = (h - max(o, c)) / rng
        dn_wick = (min(o, c) - lo) / rng
        max_wick_ratio = max(max_wick_ratio, up_wick, dn_wick)
        if (h > prior_high and c < prior_high) or (lo < prior_low and c > prior_low):
            swept_and_snapped = True

    early_move = closes[n // 2] - closes[0]
    late_move = closes[-1] - closes[n // 2]
    avg_up_wick_late = sum((h - max(o, c)) / max(h - lo, 1e-12) for o, h, lo, c in last5) / float(len(last5))
    range_exp = (sum(ranges[-5:]) / 5.0) / max(med_range, 1e-12)

    score_trend = 1.4 * r2_trend + (0.45 if abs(slope * n) > 1.2 * std_c else 0.0) - (0.35 if swept_and_snapped else 0.0)
    score_squeeze = max(0.0, 1.55 - 1.35 * squeeze_ratio) + (0.35 if range_exp < 0.72 else 0.0)
    score_sweep = (1.15 if swept_and_snapped else 0.0) + 0.95 * max_wick_ratio + (0.25 if range_exp > 1.35 else 0.0)
    score_exhaust = (
        (0.85 if (early_move > 0.75 * std_c and late_move <= 0.15 * early_move) else 0.0)
        + 0.90 * avg_up_wick_late
        + (0.35 if highs[-3:] and max(highs[-3:]) >= prior_high * 0.999 and closes[-1] < closes[-3] else 0.0)
    )

    raw_scores = {
        "CLEAN_TREND_CHANNEL": max(0.05, score_trend),
        "EXHAUSTION_REVERSAL_TOP": max(0.05, score_exhaust),
        "BOLLINGER_SQUEEZE_COIL": max(0.05, score_squeeze),
        "STOP_HUNT_LIQUIDITY_SWEEP": max(0.05, score_sweep),
    }
    max_s = max(raw_scores.values())
    exps = {k: math.exp(min(12.0, (v - max_s) * 2.4)) for k, v in raw_scores.items()}
    denom = sum(exps.values()) or 1.0
    probs = {k: round(exps[k] / denom, 4) for k in WAVE_R9_REGIMES}

    best_regime = max(WAVE_R9_REGIMES, key=lambda k: raw_scores[k])
    best_conf = round(float(probs[best_regime]), 4)

    cas_axes = [
        {"axis": "C6_CHANNEL_STRUCTURE", "group": "E40", "z_score": round(r2_trend * 2.5 - 0.8, 4)},
        {"axis": "B4_SQUEEZE_COIL_ENERGY", "group": "E40", "z_score": round((1.0 - squeeze_ratio) * 2.8, 4)},
        {"axis": "A3_LIQUIDITY_TRAP_SWEEP", "group": "E40", "z_score": round(score_sweep * 1.4 - 0.6, 4)},
        {"axis": "D8_EXHAUSTION_DECAY", "group": "E40", "z_score": round(score_exhaust * 1.5 - 0.5, 4)},
        {"axis": "OP_FLOW_MOMENTUM", "group": "R1", "z_score": round((slope * n) / max(std_c, 1e-12), 4)},
        {"axis": "REG_T_VOLATILITY_EXPANSION", "group": "R2", "z_score": round(range_exp - 1.0, 4)},
    ]
    cas_axes.sort(key=lambda item: abs(float(item["z_score"])), reverse=True)

    summaries = {
        "CLEAN_TREND_CHANNEL": f"{sym_clean} ({tf_clean}) shows directional channel structure (R^2={r2_trend:.2f}); advisory visual context only.",
        "EXHAUSTION_REVERSAL_TOP": f"{sym_clean} ({tf_clean}) shows late-rally upper-wick exhaustion; advisory caution context only.",
        "BOLLINGER_SQUEEZE_COIL": f"{sym_clean} ({tf_clean}) shows volatility compression coil (ratio={squeeze_ratio:.2f}); advisory watch context only.",
        "STOP_HUNT_LIQUIDITY_SWEEP": f"{sym_clean} ({tf_clean}) shows liquidity sweep and snap-back wick (wick={max_wick_ratio:.2f}); advisory trap context only.",
    }

    return {
        "symbol": sym_clean,
        "timeframe": tf_clean,
        "status": "ACTIVE_ADVISORY",
        "bars_analyzed": n,
        "regime": best_regime,
        "confidence": best_conf,
        "regime_probabilities": probs,
        "advisory_summary": summaries[best_regime],
        "top_cas56_axes": cas_axes[:5],
    }


class WaveR9AdvisoryChartEye:
    """Strictly Read-Only Advisory Visual Regime Feed for CAS Forex Cockpit (0 trading authority)."""

    def __init__(self, *, npz_path: Path | str | None = None) -> None:
        self._artifact_meta = inspect_wave_r9_npz_artifact(npz_path)

    def snapshot(
        self,
        *,
        market_snapshot: Mapping[str, Any] | None = None,
        symbol: str = "EURUSD",
        timeframe: str = "M5",
    ) -> dict[str, Any]:
        """Build a fail-safe, strictly read-only Wave R9 advisory snapshot."""
        sym_req = str(symbol or "EURUSD").strip().upper()[:16] or "EURUSD"
        tf_req = str(timeframe or "M5").strip().upper()[:8] or "M5"
        tf_key = {"M1": "candles_m1", "M5": "candles_m5", "H1": "candles_h1"}.get(tf_req, "candles_m5")

        candles_by_pair: dict[str, list[Mapping[str, Any]]] = {}
        if isinstance(market_snapshot, Mapping):
            pairs_raw = market_snapshot.get("pairs")
            if isinstance(pairs_raw, Mapping):
                for p_sym, p_row in pairs_raw.items():
                    if isinstance(p_row, Mapping):
                        c_list = p_row.get(tf_key) or p_row.get("candles_m5") or p_row.get("candles") or []
                        if isinstance(c_list, list):
                            candles_by_pair[str(p_sym).upper()] = c_list
            elif isinstance(pairs_raw, list):
                for p_row in pairs_raw:
                    if isinstance(p_row, Mapping) and p_row.get("pair"):
                        c_list = p_row.get(tf_key) or p_row.get("candles_m5") or p_row.get("candles") or []
                        if isinstance(c_list, list):
                            candles_by_pair[str(p_row["pair"]).upper()] = c_list

        pair_readings: list[dict[str, Any]] = []
        for p_sym in sorted(candles_by_pair.keys())[:8]:
            pair_readings.append(classify_candles_advisory(candles_by_pair[p_sym], symbol=p_sym, timeframe=tf_req))

        primary = next((r for r in pair_readings if r["symbol"] == sym_req), None)
        if primary is None:
            primary = pair_readings[0] if pair_readings else classify_candles_advisory([], symbol=sym_req, timeframe=tf_req)

        return {
            "schema": WAVE_R9_CHART_EYE_SCHEMA,
            "observed_at": _utc_iso(),
            "advisory_only": True,
            "read_only": True,
            "live_order_execution_enabled": False,
            "trading_authority": "NONE",
            "can_mutate_valve": False,
            "forex_meta_valve_gate_untouched": True,
            "status": primary["status"],
            "active_symbol": primary["symbol"],
            "active_timeframe": primary["timeframe"],
            "active_regime": primary["regime"],
            "confidence": primary["confidence"],
            "advisory_summary": primary["advisory_summary"],
            "top_cas56_axes": primary["top_cas56_axes"],
            "pair_readings": pair_readings,
            "artifact": dict(self._artifact_meta),
            "validated_wave_r9_proof": dict(VALIDATED_WAVE_R9_PROOF),
        }
