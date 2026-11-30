"""Continuous dual-cadence Autonomous AI Trader coordinator behind ForexMetaValveGate.

Removes fragile, emotional human decision-making from execution:
- Evaluates 18 markets (NAS100, US30 + 16 FX pairs) with resting broker SL + TP.
- Supports 50ms direct MT5 fast-tick burst scalping for NAS100/US30 while blocking slow
  15s public-fallback micro-scalps and wide-spread setups.
- Automatically snaps SL to breakeven and trails SL strictly monotonically in profit.
- Optionally uses Gemini Decision 1 (150-250ms) as a Fast Scout before waking heavier models.
- Gates EVERY AI proposal through ActualModelDecisionAdapter -> ForexMetaValveGate ->
  PeakEquityStore -> DailyQuotaGovernanceStore ($500-$1,000 quota lock & loss circuit) ->
  BarbellCapitalPolicy -> DualShieldBrokerRouter.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
from decimal import InvalidOperation, ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_UP, Decimal, localcontext
from hashlib import sha256
import json
import logging
import math
from pathlib import Path
import re
import sqlite3
from threading import RLock
import time
from typing import Any, Callable, Mapping, Sequence

from cas_forex_revamp.contracts import (
    ActionIntent,
    ActionKind,
    ActionOption,
    ContractError,
    DecisionFact,
    DecisionOrigin,
    DecisionRequest,
    Environment,
    EvidenceKind,
    EvidenceReference,
    InferenceBudget,
    RunScope,
    Side,
    StateReference,
    canonical_bytes,
    content_digest,
    decimal_text,
)
from cas_forex_revamp.contracts.primitives import decimal_value, utc_time
from cas_forex_revamp.operator.frontier_backends import (
    FrontierModelRegistry,
    FrontierTransportError,
    assert_safe_ai_catalog_payload,
)
from cas_forex_revamp.operator.decisions import OperatorUnavailable
from cas_forex_revamp.operator.model import ActualModelDecisionAdapter, DurableModelExecutionGate, ModelInvocation
from cas_forex_revamp.composition.phase8_live_bridge import Phase8LiveTradingBridge
from cas_forex_revamp.execution.smart_execution import (
    QuoteSnapshot,
    RefusalReason as SmartRefusalReason,
    SmartExecutionPlanner,
    SmartSliceExecutor,
)
from cas_forex_revamp.ledger.unified_ledger import UnifiedRealTimeLedger
from cas_forex_revamp.risk.demo_high_growth_profile import (
    DEMO_HIGH_GROWTH_BE_SCALE,
    DEMO_HIGH_GROWTH_DAILY_GOAL_PCT,
    DEMO_HIGH_GROWTH_DAILY_LOSS_BRAKE_PCT,
    DEMO_HIGH_GROWTH_TP_SCALE,
    DEMO_HIGH_GROWTH_TRAIL_SCALE,
    DemoHighGrowthProfile,
)
from cas_forex_revamp.risk.news_shock_shield import (
    NewsShockShield,
    TradeActionType,
)
from cas_forex_revamp.strategy.adaptive_strategy_lab import (
    AdaptiveStrategyLab,
    StrategyCandidateDecision,
    is_us_equity_pre_close_chop_ny,
)
from cas_forex_revamp.treasury.compounding_controller import (
    CompoundingAndMilestoneController,
    CompoundingControllerError,
    CompoundingMode,
    OwnerKeyRequiredError as CompoundingOwnerKeyRequiredError,
)
from cas_forex_revamp.treasury.profit_sweep import ENV_INITIAL_CAPITAL_USD
from cas_forex_revamp.venue.execution_event_bus import (
    ExecutionEventBus,
    ExecutionEventType,
)
from cas_forex_revamp.valve.aggression_dial import (
    AggressionDialStore,
    MIN_CONSTITUTIONAL_VALVE_PROB,
    HIGH_RISK_MIN_BPS,
    REFERENCE_CAPITAL_USD,
    resolve_effective_params as resolve_dial_effective_params,
    resolve_live_effective_caps,
)
from cas_forex_revamp.valve.daily_quota import (
    DailyQuotaGovernanceStore,
    QUOTA_STATUS_LOCKED,
    QUOTA_STATUS_LOSS_TRIPPED,
    QUOTA_STATUS_PROFIT_FLOOR_LOCKED,
    QUOTA_STATUS_SOFT,
    SESSION_CADENCE_AUTO,
    forex_session_label_for_utc,
    format_pacific_timestamp,
    friendly_broker_label,
    session_date_for,
    session_period_info_for,
)
from cas_forex_revamp.valve.tks_meta_valve_controller import (
    ForexMetaValveGate,
    PeakEquityStore,
    ValveDecision,
    ValveRefusalError,
    compute_drawdown_pct,
)
from cas_forex_revamp.composition.trend_regime import (
    CORRELATED_OFFSET_BLOCKED_CODE,
    MAX_PYRAMID_LEGS,
    PyramidLegSnapshot,
    REGIME_CHOP_RANGE,
    REGIME_SPREAD_SPIKE,
    REGIME_STRONG_TREND,
    REGIME_TREND_IGNITION,
    TrendRegimeDetector,
    evaluate_correlation_cap,
    evaluate_cross_market_offset_guard,
    evaluate_house_money_pyramid_leg,
)
from cas_forex_revamp.venue.dual_shield_router import BROKER_HUGOSWAY_MT5, DualShieldBrokerRouter
from cas_forex_revamp.venue.live_auth_ticket import LiveAuthorizationError
from cas_forex_revamp.venue.live_market_stream import EXPANDED_MARKETS, INDEX_INSTRUMENTS
from cas_forex_revamp.venue.macro_weather_radar import MacroWeatherRadar
from cas_forex_revamp.venue.mt5_broker_bridge import (
    MT5_CONTRACT_SIZE,
    MT5_GOLD_CONTRACT_SIZE,
    MT5_INDEX_CONTRACT_SIZE,
    MT5_MAX_VOLUME_DEFAULT,
    MT5_MIN_VOLUME,
    MT5_VOLUME_STEP,
    Mt5BridgeError,
    Mt5PaperBrokerVenue,
    Mt5SpoolBridgeTransport,
    LiveBrokerEndpointForbiddenError,
    OandaPracticeFallbackVenue,
    OrderIntent,
)

logger = logging.getLogger(__name__)

GOVERNANCE_ACTIVE = "ACTIVE"
GOVERNANCE_PAUSED_NEW_RISK = "PAUSED_NEW_RISK"
GOVERNANCE_STOPPED = "STOPPED"
GOVERNANCE_MODES = (GOVERNANCE_ACTIVE, GOVERNANCE_PAUSED_NEW_RISK, GOVERNANCE_STOPPED)

FOCUS_MODE_RESEARCH_RESPITE = "RESEARCH_RESPITE"
OPERATING_MODE_ACTIVE_TRADING = "ACTIVE_TRADING"

CAPITAL_STATUS_RECOVERY_MODE = "RECOVERY_MODE"
CAPITAL_STATUS_AT_PRINCIPAL = "AT_PRINCIPAL"
CAPITAL_STATUS_IN_SURPLUS = "IN_SURPLUS"
DEFAULT_DEMO_3BROKER_CAPITAL_USD = Decimal("300000.00")
DEFAULT_DEMO_PER_BROKER_CAPITAL_USD = Decimal("100000.00")
DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE = "DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE"
DEMO_REPLENISH_REQUIRES_FLAT_POSITIONS = "DEMO_REPLENISH_REQUIRES_FLAT_POSITIONS"
DEFAULT_DEMO_BASELINE_REANCHOR_FLOOR_PCT = Decimal("0.70")
_DEFAULT_TELEGRAM_STANDBY_SNAPSHOT: dict[str, Any] = {
    "schema": "cas-forex.telegram-alerts/1",
    "read_only": True,
    "trading_authority": "NONE",
    "enabled": False,
    "configured": False,
    "status": "STANDBY",
    "sent_count": 0,
    "dropped_count": 0,
    "error_count": 0,
    "last_sent_at": None,
    "last_event_kind": None,
    "recent_alerts": [],
}
DEFAULT_STARTUP_VAULT_RETRY_COOLDOWN_SECONDS = 5.0
DEFAULT_AI_INFERENCE_COOLDOWN_SECONDS = 0.0
DEFAULT_LIVE_AI_INFERENCE_COOLDOWN_SECONDS = 60.0
MAX_AI_INFERENCE_COOLDOWN_SECONDS = 3600.0
ENV_AI_INFERENCE_COOLDOWN_SECONDS = "CAS_FOREX_AI_INFERENCE_COOLDOWN_SECONDS"
MAX_AI_COOLDOWN_ENTRIES = 256

FEED_MT5_FAST_SPOOL = "MT5_DIRECT_SPOOL_50MS"
FEED_PUBLIC_FALLBACK = "PUBLIC_15S_FALLBACK"
GENESIS_SHA256 = "0" * 64

ENV_RISK_GEAR_MODE = "CAS_FOREX_RISK_GEAR_MODE"
RISK_GEAR_CONSERVATIVE = "CONSERVATIVE"
RISK_GEAR_AUTO_ADAPTIVE = "AUTO_ADAPTIVE"
RISK_GEAR_AGGRESSIVE = "AGGRESSIVE"
VALID_RISK_GEAR_MODES = (
    RISK_GEAR_CONSERVATIVE,
    RISK_GEAR_AUTO_ADAPTIVE,
    RISK_GEAR_AGGRESSIVE,
)

ACTIVE_GEAR_CONSERVATIVE = "CONSERVATIVE"
ACTIVE_GEAR_GROWTH = "GROWTH"
ACTIVE_GEAR_STRONG_TREND_RUNNER = "STRONG_TREND_RUNNER"

MAX_CONSTITUTIONAL_STOP_RISK_PCT = Decimal("1.00")
MAX_CONSTITUTIONAL_DRAWDOWN_PCT = Decimal("0.10")
SOFT_DRAWDOWN_DOWNSHIFT_PCT = Decimal("0.05")

COMPOUNDING_MONITORED_SYMBOLS: tuple[str, ...] = ("NAS100", "US30", "XAUUSD", "EUR_USD")
COMPOUNDING_BROKER_LABELS: tuple[str, ...] = ("Hugo's Way", "LHFX", "OANDA")
_PHASE8_SUPPORTED_BROKERS: frozenset[str] = frozenset(
    {"HUGOSWAY_MT5", "LHFX_MT5", "OANDA", "OANDA_PRACTICE", "OANDA_LIVE"}
)


def _normalize_demo_replenish_floor_ratio(raw: object) -> tuple[Decimal, Decimal]:
    """Normalize replenishment floor into (ratio in [0.10, 0.99], display_pct in [10.00, 99.00])."""
    if isinstance(raw, bool):
        raise ContractError("demo_auto_replenish_floor_pct must not be bool")
    try:
        dec = Decimal(str(raw).strip()) if not isinstance(raw, Decimal) else raw
    except (InvalidOperation, ValueError) as exc:
        raise ContractError("demo_auto_replenish_floor_pct must be a finite decimal") from exc
    if not dec.is_finite() or dec <= Decimal("0"):
        raise ContractError("demo_auto_replenish_floor_pct must be positive")
    if Decimal("0.10") <= dec <= Decimal("0.99"):
        return dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP), (
            dec * Decimal("100")
        ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if Decimal("10.00") <= dec <= Decimal("99.00"):
        return (dec / Decimal("100")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP), (
            dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        )
    raise ContractError(
        "demo_auto_replenish_floor_pct must be between 0.10 and 0.99 (or 10.00 and 99.00 percent)"
    )


class _DemoBaselineRearmVerifier:
    """Scoped verifier permitting PeakEquityStore re-arm ONLY for verified DEMO baseline re-anchor."""

    def __init__(
        self,
        *,
        expected_scope_id: str,
        expected_request_id: str,
        expected_peak: Decimal,
        execution_mode: str,
        live_trading_armed: bool,
    ) -> None:
        self._scope_id = expected_scope_id
        self._request_id = expected_request_id
        self._peak = expected_peak
        self._execution_mode = str(execution_mode or "").strip().upper()
        self._live_armed = bool(live_trading_armed)

    def verify_drawdown_rearm(
        self,
        *,
        scope_id: str,
        request_id: str,
        new_peak_equity: Decimal,
        now: datetime,
    ) -> bool:
        del now
        if self._execution_mode != "DEMO" or self._live_armed:
            return False
        return (
            scope_id == self._scope_id
            and request_id == self._request_id
            and request_id.startswith("DEMO_CAPITAL_REPLENISHED_")
            and Decimal(new_peak_equity) == self._peak
        )


def _enrich_milestone_dict(item: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(item)
    raw_mult = out.get("multiplier", "2")
    try:
        mult_int = int(Decimal(str(raw_mult)))
    except (InvalidOperation, ValueError, TypeError):
        mult_int = 2
    out["multiple"] = max(1, mult_int)
    return out


def build_enriched_compounding_payload(
    *,
    compounding_controller: CompoundingAndMilestoneController,
    phase8_bridge: Phase8LiveTradingBridge | None = None,
    fallback_news_shield: NewsShockShield | None = None,
    current_equity_usd: Decimal | None = None,
    owner_controls_allowed: bool = True,
    session_scope: str = "OWNER_FULL_CONTROL",
    execution_mode: str = "DEMO",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Build strictly 0-write enriched compounding + milestone + Phase 8 bridge snapshot."""
    ts = utc_time(now_utc, "now_utc") if now_utc is not None else datetime.now(timezone.utc)
    eff_scope = (
        "DEVICE_READ_AND_EXPLAINER"
        if str(session_scope or "").strip().upper() == "DEVICE_READ_AND_EXPLAINER"
        else "OWNER_FULL_CONTROL"
    )
    eff_owner = bool(owner_controls_allowed) and (eff_scope == "OWNER_FULL_CONTROL")
    eff_exec = "LIVE" if str(execution_mode or "DEMO").strip().upper() == "LIVE" else "DEMO"

    safe_eq_override = (
        max(Decimal("0.00"), current_equity_usd.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
        if current_equity_usd is not None
        else None
    )
    doc = dict(compounding_controller.snapshot(current_equity_usd=safe_eq_override))
    doc["milestones"] = [
        _enrich_milestone_dict(m) for m in (doc.get("milestones") or []) if isinstance(m, Mapping)
    ]
    raw_next = doc.get("next_milestone")
    doc["next_milestone"] = _enrich_milestone_dict(raw_next) if isinstance(raw_next, Mapping) else None

    shield = phase8_bridge.news_shield if phase8_bridge is not None else (fallback_news_shield or NewsShockShield())
    news_doc = shield.shield_status_snapshot(COMPOUNDING_MONITORED_SYMBOLS, now_utc=ts)

    p8_summary: dict[str, Any] | None = None
    if phase8_bridge is not None:
        eval_eq_dec = Decimal(str(doc["current_equity_usd"]))
        raw_b = phase8_bridge.bridge_snapshot(
            symbols=COMPOUNDING_MONITORED_SYMBOLS,
            current_equity_usd=eval_eq_dec,
            now_utc=ts,
        )
        bus_raw = raw_b.get("event_bus") if isinstance(raw_b.get("event_bus"), Mapping) else {}
        workers_map = bus_raw.get("async_workers") if isinstance(bus_raw.get("async_workers"), Mapping) else {}
        lanes_raw = (
            bus_raw.get("subscriber_errors_by_lane")
            if isinstance(bus_raw.get("subscriber_errors_by_lane"), Mapping)
            else {}
        )
        clean_bus = {
            "published_count": int(bus_raw.get("published_count", 0)),
            "deduped_count": int(bus_raw.get("deduped_count", 0)),
            "dropped_events": int(bus_raw.get("dropped_events", 0)),
            "subscriber_errors": int(bus_raw.get("subscriber_errors", 0)),
            "last_seq_id": int(bus_raw.get("last_seq_id", 0)),
            "replay_buffer_len": int(bus_raw.get("replay_buffer_len", 0)),
            "replay_buffer_maxlen": int(bus_raw.get("replay_buffer_maxlen", 10000)),
            "active_subscribers": int(bus_raw.get("active_subscribers", 0)),
            "subscriber_errors_by_lane": {
                "CRITICAL_PROTECTION": int(lanes_raw.get("CRITICAL_PROTECTION", 0)),
                "LEDGER_ASYNC": int(lanes_raw.get("LEDGER_ASYNC", 0)),
                "UI_SSE_ASYNC": int(lanes_raw.get("UI_SSE_ASYNC", 0)),
            },
            "async_workers": [
                {
                    "subscriber_id": str(w.get("subscriber_id", "")),
                    "name": str(w.get("name", "")),
                    "lane": str(w.get("lane", "LEDGER_ASYNC")),
                    "queue_depth": int(w.get("queue_depth", 0)),
                    "queue_maxsize": int(w.get("queue_maxsize", 1024)),
                    "in_flight": int(w.get("in_flight", 0)),
                    "delivered_count": int(w.get("delivered_count", 0)),
                    "dropped_count": int(w.get("dropped_count", 0)),
                    "error_count": int(w.get("error_count", 0)),
                    "last_error": None if w.get("last_error") is None else str(w.get("last_error")),
                    "alive": bool(w.get("alive", False)),
                }
                for w in workers_map.values()
                if isinstance(w, Mapping)
            ],
            "closed": bool(bus_raw.get("closed", False)),
        }
        p8_summary = {
            "schema": str(raw_b["schema"]),
            "as_of_utc": str(raw_b["as_of_utc"]),
            "supported_brokers": [str(b) for b in (raw_b.get("supported_brokers") or [])],
            "valve_weights_sha256": str(raw_b["valve_weights_sha256"]),
            "event_bus": clean_bus,
            "ledger": dict(raw_b["ledger"]),
        }

    doc["owner_controls_allowed"] = eff_owner
    doc["session_scope"] = eff_scope
    doc["access_mode"] = eff_scope
    doc["execution_mode"] = eff_exec
    doc["live_mode"] = eff_exec == "LIVE"
    doc["connected"] = True
    doc["brokers"] = list(COMPOUNDING_BROKER_LABELS)
    doc["news_shield"] = news_doc
    doc["phase8_bridge"] = p8_summary
    return assert_safe_ai_catalog_payload(doc)


def resolve_adaptive_risk_and_quota(
    *,
    owner_gear_mode: str,
    regime: str,
    drawdown_pct: Decimal,
    consecutive_losses: int,
    owner_max_risk_pct: Decimal,
    owner_max_drawdown_pct: Decimal,
    owner_soft_quota_usd: Decimal,
    owner_hard_quota_usd: Decimal,
) -> dict[str, Any]:
    """Resolve active Risk Gear & Dynamic Daily Profit Quota strictly inside constitutional ceilings.

    Constitutional safety invariants (immutable upper bounds):
    - Per-trade stop-loss risk can NEVER exceed 1.00% of equity (`MAX_CONSTITUTIONAL_STOP_RISK_PCT`).
    - Maximum drawdown cutoff can NEVER exceed 10.00% (`MAX_CONSTITUTIONAL_DRAWDOWN_PCT = 0.10`).
    - Configuration may only tighten (lower) these bounds, never weaken them.
    - Higher gears adjust selectivity, allocation, and daily profit quota strictly within [0.50%, 1.00%]:
      1. Conservative (CHOP_RANGE / loss streak / drawdown >= 5%): 0.50% risk, $500 soft / $1,000 hard.
      2. Growth (TREND_IGNITION, 0 losses, drawdown < 5%): 0.75% risk, $2,000 soft / $2,500 hard.
      3. Strong-Trend Runner / Aggressive (STRONG_TREND, 0 losses, drawdown < 5%): 1.00% risk, $2,000 soft / $3,000 hard.
    """
    mode = str(owner_gear_mode or RISK_GEAR_AUTO_ADAPTIVE).strip().upper()
    if mode not in VALID_RISK_GEAR_MODES:
        raise ContractError(f"owner_gear_mode must be one of {VALID_RISK_GEAR_MODES}")
    max_risk = decimal_value(owner_max_risk_pct, "owner_max_risk_pct", positive=True)
    if max_risk > MAX_CONSTITUTIONAL_STOP_RISK_PCT:
        raise ContractError(
            f"owner_max_risk_pct {decimal_text(max_risk)}% exceeds immutable constitutional 1.00% stop-risk ceiling"
        )
    max_dd = decimal_value(owner_max_drawdown_pct, "owner_max_drawdown_pct", positive=True)
    if max_dd > MAX_CONSTITUTIONAL_DRAWDOWN_PCT:
        raise ContractError(
            f"owner_max_drawdown_pct {decimal_text(max_dd)} exceeds immutable constitutional 0.10 (10.00%) drawdown ceiling"
        )
    if isinstance(drawdown_pct, bool) or not isinstance(drawdown_pct, Decimal) or not drawdown_pct.is_finite():
        raise ContractError("drawdown_pct must be a finite Decimal")
    if drawdown_pct < Decimal("0"):
        raise ContractError("drawdown_pct must be non-negative")
    dd = decimal_value(drawdown_pct.quantize(Decimal("0.0000000001"), rounding=ROUND_CEILING), "drawdown_pct")
    hard_cap = decimal_value(owner_hard_quota_usd, "owner_hard_quota_usd", positive=True)
    soft_cap = decimal_value(owner_soft_quota_usd, "owner_soft_quota_usd", positive=True)
    consec = max(0, int(consecutive_losses))
    reg = str(regime or REGIME_CHOP_RANGE).strip().upper()
    eff_soft_dd = min(SOFT_DRAWDOWN_DOWNSHIFT_PCT, max_dd)

    if mode == RISK_GEAR_CONSERVATIVE:
        active_gear = ACTIVE_GEAR_CONSERVATIVE
        target_risk = Decimal("0.50")
        target_soft = Decimal("500")
        target_hard = Decimal("1000")
        reason = "Owner selected Conservative Gear (0.50% risk · $500/$1,000 quota · 1.00%/10.00% cap)."
    elif mode == RISK_GEAR_AGGRESSIVE:
        active_gear = ACTIVE_GEAR_STRONG_TREND_RUNNER
        target_risk = Decimal("1.00")
        target_soft = Decimal("2000")
        target_hard = Decimal("3000")
        reason = "Owner selected Aggressive Gear (1.00% constitutional stop cap · $2,000/$3,000 quota)."
    else:
        if dd >= eff_soft_dd:
            active_gear = ACTIVE_GEAR_CONSERVATIVE
            target_risk = Decimal("0.50")
            target_soft = Decimal("500")
            target_hard = Decimal("1000")
            dd_pct_disp = (dd * Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
            soft_pct_disp = (eff_soft_dd * Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_CEILING)
            reason = (
                f"Auto-downshifted to Conservative Gear (drawdown {decimal_text(dd_pct_disp)}% >= {decimal_text(soft_pct_disp)}% soft floor)."
            )
        elif consec >= 1:
            active_gear = ACTIVE_GEAR_CONSERVATIVE
            target_risk = Decimal("0.50")
            target_soft = Decimal("500")
            target_hard = Decimal("1000")
            reason = f"Auto-downshifted to Conservative Gear (loss streak {consec} >= 1 · 0.50% risk)."
        elif reg == REGIME_STRONG_TREND:
            active_gear = ACTIVE_GEAR_STRONG_TREND_RUNNER
            target_risk = Decimal("1.00")
            target_soft = Decimal("2000")
            target_hard = Decimal("3000")
            reason = "Strong-Trend Runner Gear active (0 loss streak: 1.00% constitutional cap · $2,000/$3,000 quota)."
        elif reg == REGIME_TREND_IGNITION:
            active_gear = ACTIVE_GEAR_GROWTH
            target_risk = Decimal("0.75")
            target_soft = Decimal("2000")
            target_hard = Decimal("2500")
            reason = "Growth Gear active on Trend Ignition (0 loss streak: 0.75% risk · $2,000/$2,500 quota)."
        else:
            active_gear = ACTIVE_GEAR_CONSERVATIVE
            target_risk = Decimal("0.50")
            target_soft = Decimal("500")
            target_hard = Decimal("1000")
            reason = f"Conservative Gear active in {reg} regime (0.50% risk · $500/$1,000 quota)."

    eff_risk = min(target_risk, max_risk, MAX_CONSTITUTIONAL_STOP_RISK_PCT)
    eff_hard = min(target_hard, hard_cap)
    eff_soft = min(target_soft, eff_hard)
    # Also respect owner_soft_quota_usd ceiling when owner configured a tighter soft target in Conservative mode
    if soft_cap < eff_soft and mode == RISK_GEAR_CONSERVATIVE:
        eff_soft = soft_cap
    with localcontext() as ctx:
        ctx.prec = 40
        scale = (eff_risk / max_risk).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
    if scale > Decimal("1"):
        scale = Decimal("1")
    if scale < Decimal("0.01"):
        scale = Decimal("0.01")

    return {
        "owner_mode": mode,
        "active_gear": active_gear,
        "effective_risk_pct": decimal_text(eff_risk),
        "owner_max_risk_pct": decimal_text(max_risk),
        "risk_scale_factor": decimal_text(scale),
        "effective_soft_quota_usd": decimal_text(eff_soft),
        "effective_hard_quota_usd": decimal_text(eff_hard),
        "owner_hard_quota_usd": decimal_text(hard_cap),
        "soft_drawdown_downshift_pct": decimal_text(eff_soft_dd),
        "owner_max_drawdown_pct": decimal_text(max_dd),
        "reason": reason[:240],
    }


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return utc_time(dt, "timestamp").isoformat().replace("+00:00", "Z")


def _next_ny_session_rollover_utc(now_utc: datetime) -> str:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    ts = utc_time(now_utc, "now")
    try:
        ny_tz: Any = ZoneInfo("America/New_York")
    except ZoneInfoNotFoundError:
        ny_tz = timezone(timedelta(hours=-5))
    local_ny = ts.astimezone(ny_tz)
    cand_ny = datetime(local_ny.year, local_ny.month, local_ny.day, 17, 0, 0, tzinfo=ny_tz)
    if local_ny >= cand_ny:
        nxt_d = local_ny.date() + timedelta(days=1)
        cand_ny = datetime(nxt_d.year, nxt_d.month, nxt_d.day, 17, 0, 0, tzinfo=ny_tz)
    return cand_ny.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _tick_size(symbol: str) -> Decimal:
    if symbol in INDEX_INSTRUMENTS:
        return Decimal("0.01")
    if symbol.endswith("JPY"):
        return Decimal("0.001")
    return Decimal("0.00001")


def _point_unit(symbol: str) -> Decimal:
    if symbol in INDEX_INSTRUMENTS:
        return Decimal("1.00")
    if symbol.endswith("JPY"):
        return Decimal("0.01")
    return Decimal("0.0001")


def _is_us_equity_pre_close_chop(ts: datetime) -> bool:
    """Return True during the DST-aware 15:30-15:59 America/New_York Wall Street pre-close chop window."""
    return is_us_equity_pre_close_chop_ny(ts)


def _compute_live_candle_atr(candles: Any, *, max_bars: int = 10) -> Decimal | None:
    """Compute mean high-low range over recent normal M1 bars, ignoring >1.5% spike/cold-start anomalies."""
    if not isinstance(candles, list) or len(candles) < 3:
        return None
    ranges: list[Decimal] = []
    for bar in candles[-max_bars:]:
        if not isinstance(bar, Mapping):
            continue
        try:
            hi = Decimal(str(bar.get("h")))
            lo = Decimal(str(bar.get("l")))
        except (InvalidOperation, ValueError, TypeError):
            continue
        if not (hi.is_finite() and lo.is_finite()) or lo <= Decimal("0") or hi < lo:
            continue
        span = hi - lo
        mid = (hi + lo) / Decimal("2")
        if mid <= Decimal("0") or span > (mid * Decimal("0.015")):
            continue
        ranges.append(span)
    if len(ranges) < 3:
        return None
    return sum(ranges, Decimal("0")) / Decimal(len(ranges))


def _default_protection_params(
    symbol: str,
    risk_multiplier: Decimal,
    *,
    let_winners_run: bool = False,
) -> dict[str, Decimal]:
    t_sz = _tick_size(symbol)
    if symbol == "NAS100":
        be_trig, be_off = Decimal("10.00"), Decimal("1.50")
        trail_act, trail_dist = Decimal("20.00"), Decimal("12.00")
        sl_dist, tp_dist = Decimal("25.00"), Decimal("60.00")
    elif symbol == "US30":
        be_trig, be_off = Decimal("20.00"), Decimal("3.00")
        trail_act, trail_dist = Decimal("40.00"), Decimal("24.00")
        sl_dist, tp_dist = Decimal("50.00"), Decimal("120.00")
    else:
        pt = _point_unit(symbol)
        be_trig, be_off = pt * Decimal("8"), pt * Decimal("1")
        trail_act, trail_dist = pt * Decimal("15"), pt * Decimal("10")
        sl_dist, tp_dist = pt * Decimal("25"), pt * Decimal("55")
    if let_winners_run:
        be_trig = max(t_sz, (be_trig * DEMO_HIGH_GROWTH_BE_SCALE).quantize(t_sz, rounding=ROUND_HALF_UP))
        trail_act = max(t_sz, (trail_act * DEMO_HIGH_GROWTH_TRAIL_SCALE).quantize(t_sz, rounding=ROUND_HALF_UP))
        trail_dist = max(t_sz, (trail_dist * DEMO_HIGH_GROWTH_TRAIL_SCALE).quantize(t_sz, rounding=ROUND_HALF_UP))
        sl_mult = Decimal("2.40") if symbol in INDEX_INSTRUMENTS else Decimal("1.50")
        sl_dist = max(t_sz, (sl_dist * sl_mult).quantize(t_sz, rounding=ROUND_HALF_UP))
        tp_dist = max(
            (tp_dist * DEMO_HIGH_GROWTH_TP_SCALE).quantize(t_sz, rounding=ROUND_HALF_UP),
            (sl_dist * Decimal("2.20")).quantize(t_sz, rounding=ROUND_HALF_UP),
        )
        be_trig = max(be_trig, sl_dist)
        be_off = max(be_off, (sl_dist * Decimal("0.15")).quantize(t_sz, rounding=ROUND_HALF_UP))
        trail_act = max(trail_act, (sl_dist * Decimal("1.50")).quantize(t_sz, rounding=ROUND_HALF_UP))
    elif risk_multiplier < Decimal("1") and risk_multiplier > Decimal("0"):
        trail_dist = max(t_sz, (trail_dist * Decimal("0.60")).quantize(t_sz, rounding=ROUND_HALF_UP))
    return {
        "be_trigger": be_trig,
        "be_offset": be_off,
        "trail_activation": trail_act,
        "trail_distance": trail_dist,
        "sl_distance": sl_dist,
        "tp_distance": tp_dist,
    }


def _compute_fx_fee_covering_be_cushion(
    *,
    symbol: str | None,
    initial_sl_distance: Decimal | None,
    tick_size: Decimal,
    live_spread: Decimal | None,
) -> Decimal:
    """Return minimum positive BE offset covering FX broker commission (~0.7p), live spread, and stop slippage."""
    if symbol is None or symbol in INDEX_INSTRUMENTS:
        return Decimal("0")
    pt = _point_unit(symbol)
    spread_d = (
        live_spread
        if (live_spread is not None and live_spread.is_finite() and live_spread > Decimal("0"))
        else Decimal("0")
    )
    raw_pad = max(pt * Decimal("2.5"), spread_d * Decimal("1.5") + pt * Decimal("1.5"))
    pad_q = max(tick_size, raw_pad.quantize(tick_size, rounding=ROUND_HALF_UP))
    if initial_sl_distance is not None and initial_sl_distance > Decimal("0"):
        max_pad = max(tick_size, (initial_sl_distance * Decimal("0.45")).quantize(tick_size, rounding=ROUND_HALF_UP))
        return min(pad_q, max_pad)
    return pad_q


def _is_breakeven_scratch_close(
    *,
    pnl_usd: Decimal,
    protection_stage: str,
    starting_equity_usd: Decimal | None,
    peak_excursion_r: Decimal | None = None,
) -> bool:
    """Return True ONLY when a small negative close is a break-even fee/slippage scratch, not a full stop-loss.

    Exact dollar P&L, daily max-loss dollar caps, and profit floors still deduct every penny.
    """
    if pnl_usd >= Decimal("0"):
        return False
    abs_loss = -pnl_usd
    eq = (
        starting_equity_usd
        if (starting_equity_usd is not None and starting_equity_usd.is_finite() and starting_equity_usd > Decimal("0"))
        else Decimal("0")
    )
    max_eq_scratch = (
        (eq * Decimal("0.0015")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if eq > Decimal("0")
        else Decimal("25.00")
    )
    stage_norm = str(protection_stage or "").strip().upper()
    if stage_norm in ("BREAKEVEN_LOCKED", "TRAILING_ACTIVE", "TRAILING_PROFIT"):
        return abs_loss <= max(Decimal("25.00"), max_eq_scratch)
    if peak_excursion_r is not None and peak_excursion_r >= Decimal("0.50") and eq > Decimal("0"):
        dust_cap = (eq * Decimal("0.0003")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if abs_loss <= dust_cap:
            return True
    return False


def _resolve_position_protection_thresholds(
    cfg: Mapping[str, Decimal],
    *,
    initial_sl_distance: Decimal | None,
    tick_size: Decimal,
    let_winners_run: bool,
    symbol: str | None = None,
    live_spread: Decimal | None = None,
    current_excursion: Decimal | None = None,
) -> dict[str, Decimal]:
    """Scale breakeven and trailing thresholds dynamically off the position's true 1R stop distance.

    For FX pairs (and ATR-clamped XAUUSD/SPX500), scales directly from true 1R with a real fee+spread
    cushion so small-ATR stops are never trapped behind static 37.5-pip floors, and progressively
    tightens trailing stops above +1.80R and +2.20R to protect peak profits.
    """
    be_trigger = cfg["be_trigger"]
    be_offset = cfg["be_offset"]
    trail_activation = cfg["trail_activation"]
    trail_distance = cfg["trail_distance"]
    is_fx = symbol is not None and symbol not in INDEX_INSTRUMENTS
    is_atr_clamped_index = symbol in ("XAUUSD", "SPX500")
    if initial_sl_distance is not None and initial_sl_distance > Decimal("0"):
        fee_cushion = _compute_fx_fee_covering_be_cushion(
            symbol=symbol,
            initial_sl_distance=initial_sl_distance,
            tick_size=tick_size,
            live_spread=live_spread,
        )
        if let_winners_run:
            if is_fx or is_atr_clamped_index:
                be_trigger = max(
                    tick_size,
                    (initial_sl_distance * Decimal("1.00")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                be_offset = max(
                    tick_size,
                    fee_cushion,
                    (initial_sl_distance * Decimal("0.18")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_activation = max(
                    tick_size,
                    (initial_sl_distance * Decimal("1.50")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_distance = max(
                    tick_size,
                    (initial_sl_distance * Decimal("0.75")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
            else:
                be_trigger = max(
                    be_trigger,
                    (initial_sl_distance * Decimal("1.00")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                be_offset = max(
                    be_offset,
                    (initial_sl_distance * Decimal("0.15")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_activation = max(
                    trail_activation,
                    (initial_sl_distance * Decimal("1.50")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_distance = max(
                    trail_distance,
                    (initial_sl_distance * Decimal("0.75")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
            if current_excursion is not None:
                if current_excursion >= (initial_sl_distance * Decimal("2.20")):
                    trail_distance = max(
                        tick_size,
                        (initial_sl_distance * Decimal("0.35")).quantize(tick_size, rounding=ROUND_HALF_UP),
                    )
                elif current_excursion >= (initial_sl_distance * Decimal("1.80")):
                    trail_distance = max(
                        tick_size,
                        (initial_sl_distance * Decimal("0.50")).quantize(tick_size, rounding=ROUND_HALF_UP),
                    )
        else:
            if is_fx:
                be_trigger = max(
                    tick_size,
                    (initial_sl_distance * Decimal("0.54")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                be_offset = max(
                    be_offset,
                    fee_cushion,
                    (initial_sl_distance * Decimal("0.18")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_activation = max(
                    tick_size,
                    (initial_sl_distance * Decimal("1.00")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_distance = max(
                    tick_size,
                    (initial_sl_distance * Decimal("0.50")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                if current_excursion is not None and current_excursion >= (initial_sl_distance * Decimal("1.80")):
                    trail_distance = max(
                        tick_size,
                        (initial_sl_distance * Decimal("0.35")).quantize(tick_size, rounding=ROUND_HALF_UP),
                    )
            else:
                be_trigger = max(
                    be_trigger,
                    (initial_sl_distance * Decimal("0.54")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                trail_activation = max(
                    trail_activation,
                    (initial_sl_distance * Decimal("1.00")).quantize(tick_size, rounding=ROUND_HALF_UP),
                )
                if current_excursion is not None:
                    if current_excursion >= (initial_sl_distance * Decimal("2.20")):
                        trail_distance = min(
                            trail_distance,
                            max(
                                tick_size,
                                (initial_sl_distance * Decimal("0.35")).quantize(tick_size, rounding=ROUND_HALF_UP),
                            ),
                        )
                    elif current_excursion >= (initial_sl_distance * Decimal("1.80")):
                        trail_distance = min(
                            trail_distance,
                            max(
                                tick_size,
                                (initial_sl_distance * Decimal("0.50")).quantize(tick_size, rounding=ROUND_HALF_UP),
                            ),
                        )
    return {
        "be_trigger": be_trigger,
        "be_offset": be_offset,
        "trail_activation": trail_activation,
        "trail_distance": trail_distance,
    }


def _parse_positive_decimal_opt(raw: Any) -> Decimal | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        dec = raw if isinstance(raw, Decimal) else Decimal(str(raw).strip())
    except (InvalidOperation, ValueError, TypeError):
        return None
    return dec if (dec.is_finite() and dec > Decimal("0")) else None


def _latest_candle_high_low(candles_m1: Any) -> tuple[Decimal, Decimal] | None:
    if not isinstance(candles_m1, Sequence) or isinstance(candles_m1, (str, bytes)) or not candles_m1:
        return None
    last_bar = candles_m1[-1]
    if not isinstance(last_bar, Mapping):
        return None
    hi = _parse_positive_decimal_opt(last_bar.get("h") if last_bar.get("h") is not None else last_bar.get("high"))
    lo = _parse_positive_decimal_opt(last_bar.get("l") if last_bar.get("l") is not None else last_bar.get("low"))
    if hi is None or lo is None or hi < lo:
        return None
    return hi, lo


def _compute_ema(values: list[Decimal], period: int) -> Decimal | None:
    if len(values) < period:
        return None
    k = Decimal("2") / Decimal(period + 1)
    one_minus_k = Decimal("1") - k
    ema = values[0]
    for v in values[1:]:
        ema = v * k + ema * one_minus_k
    return ema


def compute_market_sessions_status(now_utc: datetime, *, mt5_tick_fresh: bool = False) -> dict[str, Any]:
    """Compute UTC open/closed status for Forex 24/5, major sessions, and US Indices/Gold."""
    ts = now_utc.astimezone(timezone.utc) if now_utc.tzinfo is not None else now_utc.replace(tzinfo=timezone.utc)
    wd = ts.weekday()  # 0=Mon..6=Sun
    hr = ts.hour
    mn = ts.minute
    forex_open = (wd in (0, 1, 2, 3)) or (wd == 6 and hr >= 22) or (wd == 4 and hr < 22)

    sessions = [
        {"id": "sydney", "label": "Sydney", "window_utc": "22:00-07:00 UTC", "open": bool(forex_open and (hr >= 22 or hr < 7))},
        {"id": "tokyo", "label": "Tokyo", "window_utc": "00:00-09:00 UTC", "open": bool(forex_open and (0 <= hr < 9))},
        {"id": "london", "label": "London", "window_utc": "07:00-16:00 UTC", "open": bool(forex_open and (7 <= hr < 16))},
        {"id": "new_york", "label": "New York", "window_utc": "12:00-21:00 UTC", "open": bool(forex_open and (12 <= hr < 21))},
        {"id": "london_ny_overlap", "label": "London-NY Overlap", "window_utc": "12:00-16:00 UTC", "open": bool(forex_open and (12 <= hr < 16))},
    ]
    if not forex_open:
        us_status = "WEEKEND_CLOSED"
        us_label = "Weekend Closed"
    elif hr == 21:
        us_status = "DAILY_BREAK"
        us_label = "Daily Break 21:00-22:00 UTC"
    elif (hr == 14 and mn >= 30) or (15 <= hr < 21):
        us_status = "CASH_OPEN"
        us_label = "Wall Street Cash OPEN 14:30-21:00 UTC"
    else:
        us_status = "EXTENDED_OPEN"
        us_label = "Extended Hours OPEN"

    return {
        "utc_time": ts.strftime("%H:%M UTC"),
        "forex_24_5_open": bool(forex_open),
        "forex_label": "FOREX 24/5 OPEN" if forex_open else "WEEKEND CLOSED",
        "us_indices_status": us_status,
        "us_indices_label": us_label,
        "mt5_tick_fresh": bool(mt5_tick_fresh),
        "sessions": sessions,
    }


class AutonomousAiTrader:
    """Dual-cadence Valve-gated autonomous trading engine with Human-as-Overseer governance."""

    def __init__(
        self,
        *,
        router: DualShieldBrokerRouter,
        model_registry: FrontierModelRegistry,
        valve_gate: ForexMetaValveGate,
        quota_store: DailyQuotaGovernanceStore | None = None,
        peak_equity_store: PeakEquityStore | None = None,
        scope: RunScope | None = None,
        journal_path: str | Path | None = None,
        owner_verifier: Any | None = None,
        fast_tick_ms: int = 50,
        clock: Callable[[], datetime] | None = None,
        execution_gate: Callable[[ModelInvocation], None] | None = None,
        protection_overrides: Mapping[str, Mapping[str, Decimal]] | None = None,
        profit_vault: Any | None = None,
        parallel_tiers: Any | None = None,
        aggression_dial: AggressionDialStore | None = None,
        risk_gear_mode: str | None = None,
        risk_gear_path: str | Path | None = None,
        initial_capital_usd: Decimal | None = None,
        startup_vault_retry_cooldown_seconds: float = DEFAULT_STARTUP_VAULT_RETRY_COOLDOWN_SECONDS,
        ai_inference_cooldown_seconds: float = DEFAULT_AI_INFERENCE_COOLDOWN_SECONDS,
        compounding_controller: CompoundingAndMilestoneController | None = None,
        phase8_bridge: Phase8LiveTradingBridge | None = None,
        demo_high_growth: DemoHighGrowthProfile | None = None,
        option_b_demo: Any | None = None,
        demo_auto_replenish_enabled: bool | None = None,
        demo_auto_replenish_floor_pct: Decimal | str | int = DEFAULT_DEMO_BASELINE_REANCHOR_FLOOR_PCT,
        state_dir: str | Path | None = None,
        telegram_notifier: Any | None = None,
        adaptive_lab: AdaptiveStrategyLab | None = None,
        macro_radar: MacroWeatherRadar | None = None,
    ) -> None:
        if not isinstance(router, DualShieldBrokerRouter):
            raise ContractError("AutonomousAiTrader requires a DualShieldBrokerRouter")
        if not isinstance(model_registry, FrontierModelRegistry):
            raise ContractError("AutonomousAiTrader requires a FrontierModelRegistry")
        if not isinstance(valve_gate, ForexMetaValveGate):
            raise ContractError("AutonomousAiTrader requires a ForexMetaValveGate")
        if type(fast_tick_ms) is not int or not (0 <= fast_tick_ms <= 5000):
            raise ContractError("fast_tick_ms must be an integer in 0..5000")
        if aggression_dial is not None and not isinstance(aggression_dial, AggressionDialStore):
            raise ContractError("aggression_dial must be an AggressionDialStore or None")
        if compounding_controller is not None and not isinstance(
            compounding_controller, CompoundingAndMilestoneController
        ):
            raise ContractError("compounding_controller must be a CompoundingAndMilestoneController or None")
        if phase8_bridge is not None and not isinstance(phase8_bridge, Phase8LiveTradingBridge):
            raise ContractError("phase8_bridge must be a Phase8LiveTradingBridge or None")
        if macro_radar is not None and not isinstance(macro_radar, MacroWeatherRadar):
            raise ContractError("macro_radar must be a MacroWeatherRadar or None")
        if (
            isinstance(ai_inference_cooldown_seconds, bool)
            or not isinstance(ai_inference_cooldown_seconds, (int, float))
            or not math.isfinite(float(ai_inference_cooldown_seconds))
            or float(ai_inference_cooldown_seconds) < 0.0
            or float(ai_inference_cooldown_seconds) > MAX_AI_INFERENCE_COOLDOWN_SECONDS
        ):
            raise ContractError(
                f"ai_inference_cooldown_seconds must be a finite number in 0..{int(MAX_AI_INFERENCE_COOLDOWN_SECONDS)}"
            )

        self._router = router
        self._registry = model_registry
        self._valve_gate = valve_gate
        self._quota = quota_store or DailyQuotaGovernanceStore()
        self._peak_store = peak_equity_store or valve_gate.peak_equity_store
        self._owner_verifier = owner_verifier
        if demo_high_growth is not None and not isinstance(demo_high_growth, DemoHighGrowthProfile):
            raise ContractError("demo_high_growth must be a DemoHighGrowthProfile or None")
        router_dhg = getattr(router.barbell, "demo_high_growth", None)
        init_dhg = (
            demo_high_growth
            if demo_high_growth is not None
            else (router_dhg if isinstance(router_dhg, DemoHighGrowthProfile) else DemoHighGrowthProfile(enabled=False))
        )
        is_live_armed = bool(getattr(router, "_live_armed", False))
        init_dhg.assert_demo_mode(
            router.execution_mode,
            live_trading_armed=is_live_armed,
            live_trading_locked=not is_live_armed,
        )
        if init_dhg.enabled and demo_high_growth is not None:
            router.set_demo_high_growth_profile(init_dhg)
            if callable(getattr(valve_gate, "set_demo_high_growth_profile", None)):
                valve_gate.set_demo_high_growth_profile(
                    init_dhg,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
        if demo_auto_replenish_enabled is not None and type(demo_auto_replenish_enabled) is not bool:
            raise ContractError("demo_auto_replenish_enabled must be bool or None")
        demo_floor_ratio, demo_floor_pct = _normalize_demo_replenish_floor_ratio(
            demo_auto_replenish_floor_pct
        )
        is_demo_exec = str(router.execution_mode).strip().upper() == "DEMO" and not is_live_armed
        if not is_demo_exec and demo_auto_replenish_enabled is True:
            raise ContractError(DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE)
        self._demo_auto_replenish_enabled: bool = (
            (True if demo_auto_replenish_enabled is None else demo_auto_replenish_enabled)
            if is_demo_exec
            else False
        )
        self._demo_auto_replenish_floor_ratio: Decimal = demo_floor_ratio
        self._demo_auto_replenish_floor_pct: Decimal = demo_floor_pct
        self._telegram_notifier = telegram_notifier
        self._demo_baseline_reanchor_count: int = 0
        self._last_demo_reanchored_at: str | None = None
        self._demo_reanchored_baseline_usd: Decimal | None = None
        self._excluded_offline_demo_brokers: tuple[str, ...] = ()
        self._demo_high_growth: DemoHighGrowthProfile = init_dhg
        self._option_b_demo: Any | None = option_b_demo
        self._adaptive_lab: AdaptiveStrategyLab | None = adaptive_lab
        self._macro_radar: MacroWeatherRadar | None = macro_radar
        self._pending_lab_decision: StrategyCandidateDecision | None = None
        self._symbol_loss_cooldown_until: dict[str, datetime] = {}
        self._fast_tick_ms = fast_tick_ms
        self._clock = clock or _utc_now
        eff_stop_ceil = router.barbell.effective_stop_risk_ceiling_pct
        eff_dd_ceil = router.barbell.effective_drawdown_ceiling_pct
        if router.barbell.max_stop_loss_equity_risk_pct > eff_stop_ceil:
            raise ContractError(
                f"router max_stop_loss_equity_risk_pct {decimal_text(router.barbell.max_stop_loss_equity_risk_pct)}% "
                f"exceeds effective ceiling {decimal_text(eff_stop_ceil)}%"
            )
        if router.barbell.max_drawdown_pct > eff_dd_ceil:
            raise ContractError(
                f"router max_drawdown_pct {decimal_text(router.barbell.max_drawdown_pct)} "
                f"exceeds effective ceiling {decimal_text(eff_dd_ceil)}"
            )
        if execution_gate is None or not callable(execution_gate):
            raise ContractError(
                "AutonomousAiTrader requires an explicit execution_gate (DurableModelExecutionGate); no-op fallback is forbidden"
            )
        self._execution_gate = execution_gate
        if isinstance(execution_gate, DurableModelExecutionGate) and hasattr(model_registry, "bind_execution_gate"):
            model_registry.bind_execution_gate(execution_gate)
        self._journal_path = Path(journal_path) if journal_path is not None else None
        self._scope = scope or RunScope(
            account_id="dual-shield-barbell",
            run_id="auto-ai-session",
            epoch=1,
            build_id="phase6-autonomous-ai-v1",
            policy_id="barbell-1pct-valve-v1",
            scenario_id="live-market-loop",
            adapter_id="autonomous-ai-trader",
        )
        self._protection_overrides = {str(k): dict(v) for k, v in (protection_overrides or {}).items()}
        self._profit_vault = profit_vault
        self._parallel_tiers = parallel_tiers
        self._aggression_dial: AggressionDialStore | None = aggression_dial
        self._last_dial_skip_reason: str | None = None
        self._risk_gear_path = Path(risk_gear_path) if risk_gear_path is not None else None
        init_gear = RISK_GEAR_AUTO_ADAPTIVE
        if risk_gear_mode is not None and str(risk_gear_mode).strip():
            cand_g = str(risk_gear_mode).strip().upper()
            if cand_g not in VALID_RISK_GEAR_MODES:
                raise ContractError(f"risk_gear_mode must be one of {VALID_RISK_GEAR_MODES}")
            init_gear = cand_g
        elif self._risk_gear_path is not None and self._risk_gear_path.is_file() and not self._risk_gear_path.is_symlink():
            try:
                saved_g = str(json.loads(self._risk_gear_path.read_text(encoding="utf-8")).get("risk_gear_mode", "")).strip().upper()
                if saved_g in VALID_RISK_GEAR_MODES:
                    init_gear = saved_g
            except (OSError, ValueError, TypeError):
                init_gear = RISK_GEAR_AUTO_ADAPTIVE
        self._risk_gear_mode = init_gear
        self._last_risk_gear: dict[str, Any] | None = None
        self._lock = RLock()
        self._inference_lock = RLock()
        self._trend_detector = TrendRegimeDetector()
        self._last_regime = REGIME_TREND_IGNITION
        self._last_effective_effort = "low"
        self._last_pyramid_leg = False
        self._governance_mode = GOVERNANCE_ACTIVE
        self._governance_reason = "Autonomous AI loop initialized under ForexMetaValveGate."
        self._cycle_seq = 0
        self._venue_seq = 1
        self._veto_count = 0
        self._last_cycle_ms = 0
        self._last_cadence = f"{fast_tick_ms}ms_FAST_TICK" if fast_tick_ms > 0 else "STANDARD"
        self._last_reason = "Awaiting market cycle evaluation."
        self._last_action = "WAIT"
        self._last_symbol: str | None = None
        self._last_evaluated_symbol: str | None = None
        self._last_evaluated_regime: str | None = None
        self._top_watch_symbol: str | None = None
        self._current_focus_status: str | None = None
        self._last_valve_score: str | None = None
        self._last_scout: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._last_quota_status: str = ""
        self._last_consec_losses: int = 0
        self._last_drawdown_pct: Decimal = Decimal("0")
        self._ai_inference_cooldown_seconds: float = float(ai_inference_cooldown_seconds)
        self._ai_cooldown_until: dict[tuple[str, str, bool], datetime] = {}
        self._ai_cooldown_reason: dict[tuple[str, str, bool], str] = {}
        self._ai_daily_cap_blocked_day: str | None = None
        self._tick_history: dict[str, deque[tuple[Decimal, Decimal]]] = {
            sym: deque(maxlen=64) for sym in EXPANDED_MARKETS
        }
        self._peak_favorable: dict[str, Decimal] = {}
        self._protection_stage: dict[str, str] = {}
        self._open_position_meta: dict[str, dict[str, Any]] = {}
        self._recent_actions: deque[dict[str, Any]] = deque(maxlen=12)
        self._journal_initialized = False
        self._startup_vault_synced = self._profit_vault is None
        self._startup_vault_retry_cooldown_seconds = max(0.0, float(startup_vault_retry_cooldown_seconds))
        self._startup_vault_next_retry_at: datetime | None = None
        self._last_vault_sync_error: str | None = None
        self._cached_vault_init_cap: Decimal | None = None
        self._cached_settled_disbursed_usd: Decimal = Decimal("0.00")
        self._cold_offline_baseline_eq: dict[tuple[str, ...], Decimal] = {}
        self._explicit_initial_capital_usd: Decimal | None = (
            decimal_value(Decimal(initial_capital_usd), "initial_capital_usd", positive=True).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            if initial_capital_usd is not None
            else None
        )
        from cas_forex_revamp.composition.state_store import (
            ensure_secure_state_directory,
            verify_non_symlink_sqlite_target,
        )

        if self._journal_path is not None:
            self._journal_path = verify_non_symlink_sqlite_target(
                self._journal_path, create_parent=True, label="AI trader cycle journal DB"
            )

        self._state_dir: Path | None = (
            ensure_secure_state_directory(state_dir) if state_dir is not None else None
        )
        resolved_comp = compounding_controller
        resolved_bridge = phase8_bridge
        if self._state_dir is not None:
            boot_ts = self._now()
            boot_principal = self._resolve_initial_capital_usd(allow_vault_io=True) or Decimal("5000.00")
            if resolved_comp is None:
                comp_db_target = verify_non_symlink_sqlite_target(
                    self._state_dir / "compounding.sqlite3",
                    create_parent=False,
                    label="compounding SQLite DB",
                )
                resolved_comp = CompoundingAndMilestoneController(
                    comp_db_target,
                    starting_principal_usd=boot_principal,
                    mode=CompoundingMode.BALANCED_SPLIT_50_50,
                    scope_id=self._scope.account_id,
                    now_utc=boot_ts,
                )
            if resolved_bridge is None:
                p8_db_target = verify_non_symlink_sqlite_target(
                    self._state_dir / "phase8_unified_ledger.sqlite3",
                    create_parent=False,
                    label="phase8 unified ledger DB",
                )
                p8_ledger = UnifiedRealTimeLedger(
                    p8_db_target,
                    scope_id=self._scope.account_id,
                    principal_usd=boot_principal,
                    sweep_ratio=Decimal("0.50"),
                    clock=self._clock,
                )
                resolved_bridge = Phase8LiveTradingBridge(
                    self._valve_gate,
                    ledger=p8_ledger,
                    event_bus=ExecutionEventBus(),
                    news_shield=NewsShockShield(),
                    smart_planner=SmartExecutionPlanner(),
                    smart_executor=SmartSliceExecutor(valve_gate=self._valve_gate, clock=self._clock),
                    compounding_controller=resolved_comp,
                )
        if (
            resolved_bridge is not None
            and resolved_comp is not None
            and resolved_bridge.compounding_controller is None
        ):
            resolved_bridge._compounding_controller = resolved_comp
        self._compounding_controller: CompoundingAndMilestoneController | None = resolved_comp
        self._phase8_bridge: Phase8LiveTradingBridge | None = resolved_bridge
        self._fallback_news_shield = NewsShockShield()
        if self._demo_high_growth.enabled:
            if callable(getattr(self._quota, "set_demo_high_growth_profile", None)):
                self._quota.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if resolved_comp is not None and callable(getattr(resolved_comp, "set_demo_high_growth_profile", None)):
                resolved_comp.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if resolved_bridge is not None and callable(getattr(resolved_bridge, "set_demo_high_growth_profile", None)):
                resolved_bridge.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._parallel_tiers is not None and callable(getattr(self._parallel_tiers, "set_demo_high_growth_profile", None)):
                self._parallel_tiers.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._option_b_demo is not None and callable(getattr(self._option_b_demo, "set_demo_high_growth_profile", None)):
                self._option_b_demo.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )

    @property
    def compounding_controller(self) -> CompoundingAndMilestoneController | None:
        return self._compounding_controller

    @property
    def phase8_bridge(self) -> Phase8LiveTradingBridge | None:
        return self._phase8_bridge

    @property
    def aggression_dial(self) -> AggressionDialStore | None:
        return self._aggression_dial

    @property
    def demo_high_growth(self) -> DemoHighGrowthProfile:
        with self._lock:
            return self._demo_high_growth

    def demo_high_growth_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._demo_high_growth.to_wire_dict()

    def _router_open_positions_count_unlocked(self) -> int:
        open_cnt = len(self._open_position_meta)
        venues_map = getattr(self._router, "venues", None)
        if isinstance(venues_map, Mapping):
            for venue in venues_map.values():
                if isinstance(venue, Mt5PaperBrokerVenue):
                    open_cnt += len(venue.positions)
                elif isinstance(venue, OandaPracticeFallbackVenue):
                    if isinstance(venue.summary, Mapping):
                        try:
                            raw_oa_cnt = venue.summary.get(
                                "openTradeCount",
                                venue.summary.get("openPositionCount", 0),
                            )
                            open_cnt += int(raw_oa_cnt or 0)
                        except (TypeError, ValueError) as exc_oa_cnt:
                            logger.debug("oanda open count parse skipped: %s", type(exc_oa_cnt).__name__)
        return open_cnt

    def _reanchor_demo_baseline_unlocked(
        self,
        *,
        reason: str,
        trigger: str,
        now: datetime,
    ) -> dict[str, Any]:
        if str(self._router.execution_mode).strip().upper() != "DEMO" or bool(
            getattr(self._router, "_live_armed", False)
        ):
            raise ContractError(DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE)
        open_cnt = self._router_open_positions_count_unlocked()
        if open_cnt > 0:
            raise ContractError(f"{DEMO_REPLENISH_REQUIRES_FLAT_POSITIONS}: {open_cnt} open")
        eq_bundle = self._router_equity_bundle_unlocked()
        online_eq = Decimal(eq_bundle["online_total_eq"]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        total_eq = Decimal(eq_bundle["total_eq"]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        target_eq = online_eq if online_eq > Decimal("0.00") else total_eq
        if target_eq <= Decimal("0.00"):
            raise ContractError("DEMO_BASELINE_REANCHOR_REQUIRES_POSITIVE_ONLINE_EQUITY")
        prev_peak = Decimal(eq_bundle["eff_dd_peak"]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        main_scope = str(getattr(self._router, "_drawdown_scope_id", "dual-shield-barbell") or "dual-shield-barbell")
        eff_scope = str(eq_bundle.get("eff_dd_scope") or main_scope)
        next_cnt = self._demo_baseline_reanchor_count + 1
        ts_iso = _iso(now)

        stores: list[Any] = [self._peak_store]
        router_pk_store = getattr(self._router, "_peak_store", None)
        if router_pk_store is not None and router_pk_store is not self._peak_store:
            stores.append(router_pk_store)
        scopes: list[str] = [eff_scope]
        if main_scope != eff_scope:
            scopes.append(main_scope)
        for st_obj in stores:
            if not callable(getattr(st_obj, "rearm_after_drawdown", None)):
                continue
            for idx_sc, sc_id in enumerate(scopes):
                req_id = f"DEMO_CAPITAL_REPLENISHED_{next_cnt}_{idx_sc}"
                st_obj.rearm_after_drawdown(
                    sc_id,
                    new_peak_equity=target_eq,
                    owner_verifier=_DemoBaselineRearmVerifier(
                        expected_scope_id=sc_id,
                        expected_request_id=req_id,
                        expected_peak=target_eq,
                        execution_mode=str(self._router.execution_mode),
                        live_trading_armed=bool(getattr(self._router, "_live_armed", False)),
                    ),
                    owner_request_id=req_id,
                    now=now,
                )
        self._router._initial_peak_equity = target_eq
        self._cold_offline_baseline_eq.clear()
        self._last_drawdown_pct = Decimal("0")
        self._symbol_loss_cooldown_until.clear()

        if hasattr(self._quota, "peek_snapshot"):
            q_snap = self._quota.peek_snapshot(now=now)
            if str(q_snap.get("status", "")) in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_LOSS_TRIPPED):
                q_req = f"DEMO_CAPITAL_REPLENISHED_Q_{next_cnt}"
                tok = f"demo-reanchor-{next_cnt}-{int(now.timestamp())}"
                self._quota.unlock_session(
                    owner_request_id=q_req,
                    reason=f"DEMO_CAPITAL_REPLENISHED:{trigger}:{reason}",
                    recovery_verifier=lambda sc, rid, tkn, _n: (
                        sc == "UNLOCK_QUOTA_SESSION" and rid == q_req and tkn == tok
                    ),
                    recovery_token=tok,
                    now=now,
                )

        self._demo_baseline_reanchor_count = next_cnt
        self._last_demo_reanchored_at = ts_iso
        self._demo_reanchored_baseline_usd = target_eq
        self._recent_actions.appendleft(
            {
                "observed_at": ts_iso,
                "kind": "DEMO_CAPITAL_REPLENISHED",
                "symbol": None,
                "detail": (
                    f"[{trigger}] DEMO baseline re-anchored: {decimal_text(prev_peak)} -> "
                    f"{decimal_text(target_eq)} USD ({reason})"
                )[:512],
            }
        )
        if self._telegram_notifier is not None:
            try:
                self._telegram_notifier.notify_demo_replenished(
                    lane="MAIN_DEMO_BASELINE",
                    previous_balance_usd=decimal_text(prev_peak),
                    added_usd="0.00",
                    new_balance_usd=decimal_text(target_eq),
                    trigger=trigger,
                )
            except Exception as exc_tg:
                logger.warning("Telegram baseline reanchor notification skipped: %s", type(exc_tg).__name__)
        return {
            "reanchored": True,
            "trigger": trigger,
            "reason": reason,
            "previous_peak_equity_usd": decimal_text(prev_peak),
            "new_baseline_equity_usd": decimal_text(target_eq),
            "reanchor_count": next_cnt,
            "observed_at": ts_iso,
        }

    def _maybe_reanchor_demo_baseline_unlocked(
        self,
        *,
        online_eq: Decimal,
        eff_eq: Decimal,
        eff_peak: Decimal,
        eff_scope: str,
        now: datetime,
    ) -> dict[str, Any] | None:
        del eff_scope
        if not self._demo_auto_replenish_enabled:
            return None
        if eff_eq <= Decimal("0") or eff_peak <= Decimal("0"):
            return None
        floor_usd = (eff_peak * self._demo_auto_replenish_floor_ratio).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        if eff_eq > floor_usd:
            return None
        if self._router_open_positions_count_unlocked() > 0:
            return None
        return self._reanchor_demo_baseline_unlocked(
            reason=f"AUTO_FLOOR_{self._demo_auto_replenish_floor_pct:.2f}PCT",
            trigger="AUTO_BASELINE_REANCHOR",
            now=now,
        )

    def reanchor_demo_baseline(
        self,
        *,
        reason: str = "OWNER_DEMO_BASELINE_REANCHOR",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Re-anchor DEMO drawdown peak/baseline to current online broker equity (strictly forbidden in LIVE)."""
        if str(self._router.execution_mode).strip().upper() != "DEMO" or bool(
            getattr(self._router, "_live_armed", False)
        ):
            raise ContractError(DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE)
        ts = self._now(now)
        clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else "OWNER_DEMO_BASELINE_REANCHOR"
        with self._lock:
            return self._reanchor_demo_baseline_unlocked(
                reason=clean_reason,
                trigger="OWNER_REANCHOR",
                now=ts,
            )

    def set_demo_auto_replenish(
        self,
        *,
        enabled: bool,
        floor_pct: Decimal | str | int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Enable/disable DEMO baseline auto-reanchor and trigger immediate check if enabled and flat."""
        if type(enabled) is not bool:
            raise ContractError("enabled must be a strict bool")
        if str(self._router.execution_mode).strip().upper() != "DEMO" or bool(
            getattr(self._router, "_live_armed", False)
        ):
            raise ContractError(DEMO_AUTO_REPLENISH_FORBIDDEN_IN_LIVE_MODE)
        ts = self._now(now)
        with self._lock:
            if floor_pct is not None:
                ratio, pct = _normalize_demo_replenish_floor_ratio(floor_pct)
                self._demo_auto_replenish_floor_ratio = ratio
                self._demo_auto_replenish_floor_pct = pct
            self._demo_auto_replenish_enabled = enabled
            reanchor_ev: dict[str, Any] | None = None
            if enabled:
                eq_bundle = self._router_equity_bundle_unlocked()
                reanchor_ev = self._maybe_reanchor_demo_baseline_unlocked(
                    online_eq=eq_bundle["online_total_eq"],
                    eff_eq=eq_bundle["eff_dd_eq"],
                    eff_peak=eq_bundle["eff_dd_peak"],
                    eff_scope=str(eq_bundle.get("eff_dd_scope") or ""),
                    now=ts,
                )
            return {
                "ok": True,
                "demo_auto_replenish_enabled": bool(self._demo_auto_replenish_enabled),
                "demo_auto_replenish_floor_pct": f"{self._demo_auto_replenish_floor_pct:.2f}",
                "reanchor_event": reanchor_ev,
                "observed_at": _iso(ts),
            }

    def _effective_stop_risk_ceiling_pct(self) -> Decimal:
        with self._lock:
            return self._demo_high_growth.effective_stop_risk_ceiling_pct()

    def _effective_drawdown_ceiling_pct(self) -> Decimal:
        with self._lock:
            return self._demo_high_growth.effective_drawdown_ceiling_pct()

    def bind_adaptive_strategy_lab(self, lab: AdaptiveStrategyLab | None) -> None:
        with self._lock:
            self._adaptive_lab = lab

    @property
    def adaptive_strategy_lab(self) -> AdaptiveStrategyLab | None:
        return self._adaptive_lab

    def bind_macro_radar(self, radar: MacroWeatherRadar | None) -> None:
        if radar is not None and not isinstance(radar, MacroWeatherRadar):
            raise ContractError("macro_radar must be a MacroWeatherRadar or None")
        with self._lock:
            self._macro_radar = radar

    @property
    def macro_radar(self) -> MacroWeatherRadar | None:
        return getattr(self, "_macro_radar", None)

    def bind_option_b_demo(self, option_b_demo: Any | None) -> None:
        with self._lock:
            self._option_b_demo = option_b_demo
            if (
                option_b_demo is not None
                and self._demo_high_growth.enabled
                and callable(getattr(option_b_demo, "set_demo_high_growth_profile", None))
            ):
                is_live_armed = bool(getattr(self._router, "_live_armed", False))
                option_b_demo.set_demo_high_growth_profile(
                    self._demo_high_growth,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )

    def set_demo_high_growth_profile(self, profile: DemoHighGrowthProfile) -> dict[str, Any]:
        if not isinstance(profile, DemoHighGrowthProfile):
            raise ContractError("profile must be a DemoHighGrowthProfile")
        is_live_armed = bool(getattr(self._router, "_live_armed", False))
        profile.assert_demo_mode(
            self._router.execution_mode,
            live_trading_armed=is_live_armed,
            live_trading_locked=not is_live_armed,
        )
        ts = self._now()
        with self._lock:
            self._router.set_demo_high_growth_profile(profile)
            if callable(getattr(self._quota, "set_demo_high_growth_profile", None)):
                self._quota.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if callable(getattr(self._valve_gate, "set_demo_high_growth_profile", None)):
                self._valve_gate.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._compounding_controller is not None and callable(
                getattr(self._compounding_controller, "set_demo_high_growth_profile", None)
            ):
                self._compounding_controller.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._phase8_bridge is not None and callable(
                getattr(self._phase8_bridge, "set_demo_high_growth_profile", None)
            ):
                self._phase8_bridge.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._parallel_tiers is not None and callable(
                getattr(self._parallel_tiers, "set_demo_high_growth_profile", None)
            ):
                self._parallel_tiers.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            if self._option_b_demo is not None and callable(
                getattr(self._option_b_demo, "set_demo_high_growth_profile", None)
            ):
                self._option_b_demo.set_demo_high_growth_profile(
                    profile,
                    execution_mode=self._router.execution_mode,
                    live_trading_armed=is_live_armed,
                    live_trading_locked=not is_live_armed,
                )
            self._demo_high_growth = profile
            eff_sweep = profile.effective_sweep_ratio(Decimal("0.50"))
            if profile.enabled and profile.compounding_100pct:
                if self._compounding_controller is not None:
                    self._compounding_controller.set_compounding_mode(
                        CompoundingMode.FULL_COMPOUND_100,
                        owner_controls_allowed=True,
                        actor="demo-high-growth-profile",
                        now_utc=ts,
                    )
                if self._profit_vault is not None:
                    self._profit_vault.set_config(sweep_ratio=Decimal("0.00"), auto_sweep_enabled=True)
            elif not profile.enabled:
                if self._profit_vault is not None:
                    self._profit_vault.set_config(sweep_ratio=eff_sweep, auto_sweep_enabled=True)
            self._recent_actions.appendleft({
                "observed_at": _iso(ts),
                "kind": "DEMO_HIGH_GROWTH_PROFILE",
                "symbol": None,
                "detail": (
                    f"DEMO High-Growth Practice Profile ENABLED ({decimal_text(profile.target_risk_pct)}%/"
                    f"{decimal_text(profile.max_risk_pct)}% risk · "
                    f"{decimal_text((profile.max_drawdown_pct * Decimal('100')).quantize(Decimal('0.01')))}% DD · "
                    f"{profile.post_loss_cooldown_seconds}s cooldown)"
                    if profile.enabled
                    else "DEMO High-Growth Practice Profile DISABLED (restored 1.00% / 10.00% defaults)"
                ),
            })
            return profile.to_wire_dict()

    def bind_compounding_controller(self, controller: CompoundingAndMilestoneController | None) -> None:
        if controller is not None and not isinstance(controller, CompoundingAndMilestoneController):
            raise ContractError("controller must be a CompoundingAndMilestoneController or None")
        with self._lock:
            self._compounding_controller = controller
            if self._phase8_bridge is not None:
                self._phase8_bridge._compounding_controller = controller

    def bind_phase8_bridge(self, bridge: Phase8LiveTradingBridge | None) -> None:
        if bridge is not None and not isinstance(bridge, Phase8LiveTradingBridge):
            raise ContractError("bridge must be a Phase8LiveTradingBridge or None")
        with self._lock:
            self._phase8_bridge = bridge
            if bridge is not None and self._compounding_controller is not None and bridge.compounding_controller is None:
                bridge._compounding_controller = self._compounding_controller

    def close(self, timeout: float = 2.0, *, drain: bool = True) -> bool:
        """Cleanly shut down Phase8LiveTradingBridge / ExecutionEventBus worker threads (0 leaked threads)."""
        bridge = self._phase8_bridge
        if bridge is None:
            return True
        return bridge.close(timeout=timeout, drain=drain)

    shutdown = close

    def _resolve_phase8_broker_id(self, candidate: str | None = None) -> str:
        raw = str(candidate or "").strip().upper()
        if raw in _PHASE8_SUPPORTED_BROKERS:
            return raw
        active_brk = str(getattr(self._router, "active_broker_id", "") or "").strip().upper()
        if active_brk in _PHASE8_SUPPORTED_BROKERS:
            return active_brk
        for b_id in self._router.priority_order:
            cand = str(b_id or "").strip().upper()
            if cand in _PHASE8_SUPPORTED_BROKERS:
                return cand
        return "HUGOSWAY_MT5"

    def _has_connected_broker_equity_unlocked(self) -> bool:
        for venue in self._router.venues.values():
            if isinstance(venue, Mt5PaperBrokerVenue):
                if venue.account is not None and not getattr(venue, "is_offline", False):
                    return True
            elif isinstance(venue, OandaPracticeFallbackVenue):
                oanda_off = (
                    callable(getattr(self._router, "is_broker_offline", None))
                    and self._router.is_broker_offline(venue.broker_id)
                )
                if not oanda_off and (venue.summary is not None or venue.nav is not None):
                    return True
        return False

    def _compounding_starting_principal_ro(self) -> Decimal | None:
        ctrl = self._compounding_controller
        if ctrl is None:
            return None
        try:
            snap = ctrl.snapshot()
            return Decimal(str(snap["starting_principal_usd"])).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        except Exception as exc_cp:
            logger.debug("compounding principal read skipped: %s", type(exc_cp).__name__)
            return None

    def _sync_vault_sweep_ratio_for_write(self, economic_equity_usd: Decimal) -> Decimal | None:
        """Synchronize ProfitSweepVault sweep_ratio from CompoundingAndMilestoneController strictly on write paths."""
        ctrl = self._compounding_controller
        vault = self._profit_vault
        if ctrl is None or vault is None or not hasattr(vault, "set_config"):
            return None
        safe_eq = max(Decimal("0.00"), economic_equity_usd.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
        eff_ratio = ctrl.effective_vault_sweep_ratio(safe_eq)
        try:
            v_cur = vault.snapshot() if hasattr(vault, "snapshot") else {}
            cur_ratio = Decimal(str(v_cur.get("sweep_ratio", "0.50"))).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            cur_auto = bool(v_cur.get("auto_sweep_enabled", True))
            if cur_ratio != eff_ratio or not cur_auto:
                vault.set_config(sweep_ratio=eff_ratio, auto_sweep_enabled=True)
        except Exception as exc_vs:
            logger.warning("compounding->vault sweep_ratio sync skipped: %s", type(exc_vs).__name__)
        return eff_ratio

    def _live_economic_equity_for_compounding(self) -> tuple[Decimal | None, Decimal, str]:
        v_snap = self._read_vault_snapshot_outside_lock()
        with self._lock:
            eq_bundle = self._router_equity_bundle_unlocked()
            total_eq = eq_bundle["total_eq"]
            has_live = self._has_connected_broker_equity_unlocked() or total_eq > Decimal("0")
            ps = self._principal_surplus_metrics(
                total_eq,
                v_snap=v_snap,
                equities=eq_bundle["equities"],
                offline_brokers=eq_bundle["offline_brokers"],
            )
            econ_eq = ps["economic_equity_usd"]
            if ps.get("cold_offline_unknown") and econ_eq < ps["principal_usd"]:
                econ_eq = max(
                    Decimal("0.00"),
                    (ps["principal_usd"] + ps["net_surplus_usd"]).quantize(
                        Decimal("0.01"), rounding=ROUND_HALF_UP
                    ),
                )
            exec_mode = "LIVE" if str(self._router.execution_mode).upper() == "LIVE" else "DEMO"
        return (econ_eq if has_live else None), econ_eq, exec_mode

    def compounding_snapshot(
        self,
        *,
        owner_controls_allowed: bool = True,
        session_scope: str = "OWNER_FULL_CONTROL",
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Return strictly 0-write compounding, House-Money, and Phase 8 bridge snapshot."""
        ctrl = self._compounding_controller
        if ctrl is None:
            return None
        ts = self._now(now)
        live_eq_opt, _, exec_mode = self._live_economic_equity_for_compounding()
        return build_enriched_compounding_payload(
            compounding_controller=ctrl,
            phase8_bridge=self._phase8_bridge,
            fallback_news_shield=self._fallback_news_shield,
            current_equity_usd=live_eq_opt,
            owner_controls_allowed=owner_controls_allowed,
            session_scope=session_scope,
            execution_mode=exec_mode,
            now_utc=ts,
        )

    def set_compounding_mode(
        self,
        mode: CompoundingMode | str,
        *,
        compounding_target_usd: Decimal | None = None,
        house_money_target_usd: Decimal | None = None,
        custom_vault_ratio: Decimal | None = None,
        post_target_vault_ratio: Decimal | None = None,
        auto_enable_vault_at_target: bool | None = None,
        owner_controls_allowed: bool = True,
        actor: str = "cockpit-owner",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Owner-gated compounding mode mutation; syncs ProfitSweepVault sweep_ratio immediately."""
        ctrl = self._compounding_controller
        if ctrl is None:
            raise ContractError("CompoundingAndMilestoneController is not attached")
        ts = self._now(now)
        ctrl.set_compounding_mode(
            mode,
            compounding_target_usd=compounding_target_usd,
            house_money_target_usd=house_money_target_usd,
            custom_vault_ratio=custom_vault_ratio,
            post_target_vault_ratio=post_target_vault_ratio,
            auto_enable_vault_at_target=auto_enable_vault_at_target,
            owner_controls_allowed=owner_controls_allowed,
            actor=actor,
            now_utc=ts,
        )
        live_eq_opt, econ_eq, _ = self._live_economic_equity_for_compounding()
        eval_eq = live_eq_opt if live_eq_opt is not None else Decimal(str(ctrl.snapshot()["current_equity_usd"]))
        self._sync_vault_sweep_ratio_for_write(eval_eq if eval_eq >= Decimal("0") else econ_eq)
        snap = self.compounding_snapshot(
            owner_controls_allowed=owner_controls_allowed,
            session_scope="OWNER_FULL_CONTROL" if owner_controls_allowed else "DEVICE_READ_AND_EXPLAINER",
            now=ts,
        )
        if snap is None:
            raise ContractError("Compounding snapshot unavailable")
        return snap

    def acknowledge_principal_withdrawn(
        self,
        amount_usd: Decimal | None = None,
        *,
        owner_controls_allowed: bool = True,
        actor: str = "cockpit-owner",
        post_withdrawal_equity_usd: Decimal | None = None,
        note: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Owner-gated House-Money original principal pull-out acknowledgment."""
        ctrl = self._compounding_controller
        if ctrl is None:
            raise ContractError("CompoundingAndMilestoneController is not attached")
        if not owner_controls_allowed:
            raise CompoundingOwnerKeyRequiredError(
                "Owner key required: acknowledge_principal_withdrawn is forbidden for read-only devices"
            )
        if note is not None:
            if not isinstance(note, str) or len(note) > 240 or any(ch in note for ch in ("\x00", "\r", "\n")):
                raise CompoundingControllerError("note must be a clean string of at most 240 characters")
        ts = self._now(now)
        resolved_amt = amount_usd
        if resolved_amt is None:
            cur_snap = self.compounding_snapshot(owner_controls_allowed=True, now=ts) or ctrl.snapshot()
            sugg = Decimal(str(cur_snap["suggested_principal_pullout_usd"]))
            resolved_amt = sugg if sugg > Decimal("0.00") else Decimal(str(cur_snap["starting_principal_usd"]))
        ctrl.acknowledge_principal_withdrawn(
            resolved_amt,
            owner_controls_allowed=owner_controls_allowed,
            actor=actor,
            post_withdrawal_equity_usd=post_withdrawal_equity_usd,
            now_utc=ts,
        )
        snap = self.compounding_snapshot(
            owner_controls_allowed=owner_controls_allowed,
            session_scope="OWNER_FULL_CONTROL",
            now=ts,
        )
        if snap is None:
            raise ContractError("Compounding snapshot unavailable")
        return snap

    def _connect_journal(self) -> sqlite3.Connection | None:
        if self._journal_path is None:
            return None
        from cas_forex_revamp.composition.state_store import open_verified_sqlite_connection

        conn = open_verified_sqlite_connection(
            self._journal_path,
            read_only=False,
            timeout=10.0,
            create_parent=True,
            label="AI trader cycle journal DB",
        )
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        if not self._journal_initialized:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ai_trader_cycles (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    cycle_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    symbol TEXT,
                    valve_score TEXT,
                    payload_json TEXT NOT NULL,
                    prev_sha256 TEXT NOT NULL,
                    record_sha256 TEXT NOT NULL
                )
                """
            )
            self._journal_initialized = True
        return conn

    def _append_journal_cycle(self, report: Mapping[str, Any]) -> None:
        conn = self._connect_journal()
        if conn is None:
            return
        try:
            conn.execute("BEGIN IMMEDIATE")
            prev = conn.execute("SELECT record_sha256 FROM ai_trader_cycles ORDER BY seq DESC LIMIT 1").fetchone()
            prev_sha = str(prev[0]) if prev is not None else GENESIS_SHA256
            payload_str = canonical_bytes(dict(report)).decode("utf-8")
            rec_sha = sha256(
                canonical_bytes({"prev": prev_sha, "payload": payload_str})
            ).hexdigest()
            conn.execute(
                """
                INSERT INTO ai_trader_cycles (
                    cycle_id, observed_at, model_id, action, symbol, valve_score,
                    payload_json, prev_sha256, record_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(report["cycle_id"]),
                    str(report["observed_at"]),
                    str(report["model_id"]),
                    str(report["action"]),
                    report.get("symbol"),
                    report.get("valve_score"),
                    payload_str,
                    prev_sha,
                    rec_sha,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    @property
    def quota_store(self) -> DailyQuotaGovernanceStore:
        return self._quota

    @property
    def governance_mode(self) -> str:
        with self._lock:
            return self._governance_mode

    @property
    def aggression_dial(self) -> AggressionDialStore | None:
        with self._lock:
            return self._aggression_dial

    def bind_aggression_dial(self, store: AggressionDialStore | None) -> None:
        if store is not None and not isinstance(store, AggressionDialStore):
            raise ContractError("aggression_dial must be an AggressionDialStore or None")
        with self._lock:
            self._aggression_dial = store

    def _read_dial_snapshot_outside_lock(self) -> dict[str, Any] | None:
        with self._lock:
            dial = self._aggression_dial
        if dial is None:
            return None
        return dial.snapshot()

    def _router_equity_bundle_unlocked(self) -> dict[str, Any]:
        equities = self._router.equities()
        total_eq = self._router.barbell.total_equity(equities)
        if (
            callable(getattr(self._router, "is_broker_offline", None))
            and hasattr(self._router, "priority_order")
        ):
            offline_ids = [
                b for b in self._router.priority_order if self._router.is_broker_offline(b)
            ]
            offline_set = set(offline_ids)
            venues_map = self._router.venues if hasattr(self._router, "venues") else {}
            online_eq_map = {
                b: val
                for b, val in equities.items()
                if b not in offline_set and (b in venues_map or val > Decimal("0"))
            }
        else:
            offline_ids = (
                list(self._router.offline_brokers())
                if callable(getattr(self._router, "offline_brokers", None))
                else []
            )
            online_eq_map = (
                self._router.online_equities()
                if callable(getattr(self._router, "online_equities", None))
                else dict(equities)
            )
        online_total_eq = self._router.barbell.total_equity(online_eq_map)
        if callable(getattr(self._router, "effective_drawdown_state", None)):
            eff_dd_eq, eff_dd_peak, eff_dd_pct = self._router.effective_drawdown_state(
                equities=equities, offline_brokers=offline_ids
            )
        else:
            eff_dd_eq = total_eq
            eff_dd_peak = self._router.peak_equity() or total_eq
            eff_dd_pct = (
                compute_drawdown_pct(eff_dd_eq, eff_dd_peak)
                if (eff_dd_peak is not None and eff_dd_peak > Decimal("0"))
                else Decimal("0")
            )
        if callable(getattr(self._router, "effective_drawdown_scope_id", None)):
            eff_dd_scope = str(
                self._router.effective_drawdown_scope_id(
                    equities=equities, offline_brokers=offline_ids
                )
                or "dual-shield-barbell"
            )
        else:
            eff_dd_scope = "dual-shield-barbell"
        self._last_drawdown_pct = (
            eff_dd_pct.quantize(Decimal("0.0000000001"), rounding=ROUND_CEILING)
            if eff_dd_pct > Decimal("0")
            else Decimal("0")
        )
        return {
            "equities": equities,
            "total_eq": total_eq,
            "online_equities": online_eq_map,
            "online_total_eq": online_total_eq,
            "offline_brokers": offline_ids,
            "eff_dd_eq": eff_dd_eq,
            "eff_dd_peak": eff_dd_peak if eff_dd_peak is not None else eff_dd_eq,
            "eff_dd_scope": eff_dd_scope,
        }

    def has_open_positions_fast(self) -> bool:
        """Lock-minimal check used by the 50ms loop to skip redundant idle WAIT cycles."""
        with self._lock:
            if self._open_position_meta:
                return True
        venues_map = getattr(self._router, "venues", None)
        if isinstance(venues_map, Mapping):
            for venue in venues_map.values():
                if isinstance(venue, Mt5PaperBrokerVenue) and bool(venue.positions):
                    return True
        return False

    def metrics_summary(self) -> dict[str, Any]:
        """Lightweight 0-broker-I/O trader summary for /api/metrics."""
        with self._lock:
            q_status = self._last_quota_status
            if not q_status and hasattr(self._quota, "peek_snapshot"):
                q_snap = self._quota.peek_snapshot(now=self._now())
                q_status = str(q_snap.get("status", ""))
                self._last_quota_status = q_status
                self._last_consec_losses = max(0, int(q_snap.get("consecutive_losses", 0) or 0))
            eff_status = (
                q_status
                if q_status in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED, QUOTA_STATUS_LOSS_TRIPPED)
                else self._governance_mode
            )
            return {
                "governance_mode": str(self._governance_mode),
                "effective_status": str(eff_status),
                "cycle_count": int(self._cycle_seq),
                "veto_count": int(self._veto_count),
            }

    def dial_context_summary(self) -> dict[str, Any]:
        """Lightweight 0-broker-I/O context summary for /api/aggression-dial."""
        with self._lock:
            q_status = self._last_quota_status
            consec = int(self._last_consec_losses)
            if not q_status and hasattr(self._quota, "peek_snapshot"):
                q_snap = self._quota.peek_snapshot(now=self._now())
                q_status = str(q_snap.get("status", ""))
                consec = max(0, int(q_snap.get("consecutive_losses", 0) or 0))
                self._last_quota_status = q_status
                self._last_consec_losses = consec
            return {
                "last_regime": str(self._last_regime or "NEUTRAL"),
                "consecutive_losses": consec,
                "drawdown_pct": decimal_text(self._last_drawdown_pct),
                "last_valve_score": self._last_valve_score,
            }

    @staticmethod
    def _format_offline_broker_notice(offline_ids: list[str], online_eq_q: Decimal) -> str | None:
        if not offline_ids:
            return None
        labels: list[str] = []
        for b in offline_ids:
            lbl = friendly_broker_label(b)
            if lbl not in labels:
                labels.append(lbl)
        names_text = ", ".join(labels)
        verb = "is" if len(labels) == 1 else "are"
        return (
            f"{names_text} {verb} temporarily offline — disconnected account equity is excluded from "
            f"trading loss and drawdown checks (verified online funds: ${decimal_text(online_eq_q)}; "
            f"not a trading loss)."
        )

    _build_offline_broker_notice = _format_offline_broker_notice

    def _resolve_master_dial_summary_unlocked(
        self,
        *,
        regime: str,
        total_eq: Decimal,
        peak_eq: Decimal,
        quota_snap: Mapping[str, Any],
        raw_dial: Mapping[str, Any] | None,
        dd_curr_eq: Decimal | None = None,
    ) -> dict[str, Any] | None:
        if raw_dial is None:
            return None
        cap_base = (
            total_eq
            if total_eq > Decimal("0")
            else (self._explicit_initial_capital_usd or REFERENCE_CAPITAL_USD)
        )
        eff_curr = dd_curr_eq if dd_curr_eq is not None else total_eq
        raw_dd = (
            compute_drawdown_pct(eff_curr, peak_eq)
            if (peak_eq > Decimal("0") and eff_curr > Decimal("0"))
            else Decimal("0")
        )
        dd_q = max(Decimal("0"), raw_dd.quantize(Decimal("0.000001"), rounding=ROUND_CEILING))
        consec = max(0, int(quota_snap.get("consecutive_losses", 0) or 0))
        v_score_dec = Decimal("0.60")
        if self._last_valve_score not in (None, ""):
            try:
                parsed_vs = Decimal(str(self._last_valve_score))
                if parsed_vs.is_finite():
                    v_score_dec = min(
                        Decimal("1.00"),
                        max(Decimal("0.00"), parsed_vs.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)),
                    )
            except (InvalidOperation, ValueError, TypeError):
                v_score_dec = Decimal("0.60")
        clean_reg = str(regime or self._last_regime or REGIME_TREND_IGNITION).strip().upper() or REGIME_TREND_IGNITION
        exec_mode_up = str(getattr(self._router, "execution_mode", "DEMO") or "DEMO").strip().upper()
        is_live_exec = exec_mode_up == "LIVE" or bool(getattr(self._router, "live_trading_armed", False))
        raw_scope = str(raw_dial.get("scope_id") or "")
        raw_conf_ceil = int(raw_dial.get("live_high_risk_confirmed_ceiling_bps", 0) or 0)
        raw_conf_scope = str(raw_dial.get("live_high_risk_confirmed_scope") or "")
        raw_conf_at = str(raw_dial.get("live_high_risk_confirmed_at") or "")
        eff_base_bps, eff_ai_en, eff_ceil_bps, live_prov_ok = resolve_live_effective_caps(
            int(raw_dial["master_risk_bps"]),
            bool(raw_dial["ai_discretion_enabled"]),
            int(raw_dial["ai_discretion_ceiling_bps"]),
            live_mode=is_live_exec,
            confirmed_ceiling_bps=raw_conf_ceil,
            confirmed_scope=raw_conf_scope,
            scope_id=raw_scope,
            confirmed_at=raw_conf_at,
        )
        eff = resolve_dial_effective_params(
            eff_base_bps,
            cap_base,
            ai_discretion_enabled=eff_ai_en,
            ai_discretion_ceiling_bps=eff_ceil_bps,
            regime=clean_reg,
            consecutive_losses=consec,
            drawdown_pct=dd_q,
            valve_score=v_score_dec,
        )
        macro_radar_obj = getattr(self, "_macro_radar", None)
        if macro_radar_obj is not None:
            msnap = macro_radar_obj.snapshot()
            m_cap = msnap.get("recommended_risk_cap_bps")
            if (
                msnap.get("enabled")
                and msnap.get("enforcement_mode") == "ACTIVE_GUARD"
                and msnap.get("fresh")
                and isinstance(m_cap, int)
                and 20 <= m_cap < int(eff["effective_risk_bps"])
            ):
                capped = resolve_dial_effective_params(
                    m_cap,
                    cap_base,
                    ai_discretion_enabled=False,
                    ai_discretion_ceiling_bps=m_cap,
                    regime=clean_reg,
                    consecutive_losses=consec,
                    drawdown_pct=dd_q,
                    valve_score=v_score_dec,
                )
                eff = dict(eff)
                for k_cap in (
                    "effective_risk_bps",
                    "effective_risk_pct",
                    "effective_label",
                    "css_class",
                    "risk_per_trade_usd",
                    "max_open_trades",
                    "min_signal_prob",
                ):
                    eff[k_cap] = capped[k_cap]
                eff["ai_discretion_shifted"] = True
                eff["ai_discretion_direction"] = "DOWN"
                eff["ai_discretion_reason"] = (
                    f"Macro Weather Radar {msnap['weather_level']}: "
                    f"capped to {capped['effective_risk_pct']}% {capped['effective_label']}"
                )
        out = {
            "schema": "cas-forex.aggression-dial-summary/1",
            "scope_id": str(raw_dial["scope_id"]),
            "master_risk_bps": int(eff["requested_risk_bps"]),
            "master_risk_pct": str(eff["requested_risk_pct"]),
            "effective_risk_bps": int(eff["effective_risk_bps"]),
            "effective_risk_pct": str(eff["effective_risk_pct"]),
            "effective_label": str(eff["effective_label"]),
            "css_class": str(eff["css_class"]),
            "ai_discretion_enabled": bool(eff["ai_discretion_enabled"]),
            "ai_discretion_ceiling_bps": int(eff["ai_discretion_ceiling_bps"]),
            "ai_discretion_reason": str(eff["ai_discretion_reason"]),
            "ai_discretion_shifted": bool(eff["ai_discretion_shifted"]),
            "ai_discretion_direction": str(eff["ai_discretion_direction"]),
            "capital_usd": str(eff["capital_usd"]),
            "risk_per_trade_usd": str(eff["risk_per_trade_usd"]),
            "max_open_trades": int(eff["max_open_trades"]),
            "min_signal_prob": str(eff["min_signal_prob"]),
            "session_goal_usd": str(eff["session_goal_usd"]),
            "soft_goal_usd": str(eff["soft_goal_usd"]),
            "daily_loss_brake_usd": str(eff["daily_loss_brake_usd"]),
            "max_drawdown_pct": str(eff["max_drawdown_pct"]),
            "regime": str(eff["regime"]),
            "consecutive_losses": int(eff["consecutive_losses"]),
            "live_high_risk_confirmed": bool(live_prov_ok) if is_live_exec else bool(raw_dial.get("live_high_risk_confirmed", False)),
            "live_high_risk_confirmed_ceiling_bps": int(raw_conf_ceil) if live_prov_ok else 0,
            "drawdown_pct": str(eff["drawdown_pct"]),
            "valve_score": str(eff["valve_score"]),
            "audit_count": int(raw_dial["audit_count"]),
            "audit_head_sha256": str(raw_dial["audit_head_sha256"]),
        }
        return out

    @property
    def risk_gear_mode(self) -> str:
        with self._lock:
            return self._risk_gear_mode

    def _resolve_risk_gear(
        self,
        *,
        regime: str,
        total_eq: Decimal,
        peak_eq: Decimal,
        quota_snap: Mapping[str, Any],
    ) -> dict[str, Any]:
        dd_pct = compute_drawdown_pct(total_eq, peak_eq) if (peak_eq > Decimal("0") and total_eq > Decimal("0")) else Decimal("0")
        consec = int(quota_snap.get("consecutive_losses", 0) or 0)
        owner_soft = Decimal(str(quota_snap.get("soft_quota_usd", "500")))
        owner_hard = Decimal(str(quota_snap.get("hard_quota_usd", "1000")))
        resolved = resolve_adaptive_risk_and_quota(
            owner_gear_mode=self._risk_gear_mode,
            regime=regime,
            drawdown_pct=dd_pct,
            consecutive_losses=consec,
            owner_max_risk_pct=min(self._router.barbell.max_stop_loss_equity_risk_pct, MAX_CONSTITUTIONAL_STOP_RISK_PCT),
            owner_max_drawdown_pct=min(self._router.barbell.max_drawdown_pct, MAX_CONSTITUTIONAL_DRAWDOWN_PCT),
            owner_soft_quota_usd=owner_soft,
            owner_hard_quota_usd=owner_hard,
        )
        self._last_risk_gear = resolved
        return resolved

    def set_risk_gear_mode(
        self,
        mode: str,
        *,
        reason: str = "Overseer updated risk gear mode",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        clean = str(mode or "").strip().upper()
        if clean not in VALID_RISK_GEAR_MODES:
            raise ContractError(f"risk_gear must be one of {VALID_RISK_GEAR_MODES}")
        ts = self._now(now)
        with self._lock:
            self._risk_gear_mode = clean
            if self._risk_gear_path is not None and not self._risk_gear_path.is_symlink():
                try:
                    self._risk_gear_path.parent.mkdir(parents=True, exist_ok=True)
                    self._risk_gear_path.write_text(
                        json.dumps({"risk_gear_mode": clean, "updated_at": _iso(ts)}) + "\n",
                        encoding="utf-8",
                    )
                except OSError as exc:
                    logger.warning("Failed to persist risk_gear_mode: %s", type(exc).__name__)
            self._recent_actions.append({
                "observed_at": _iso(ts),
                "kind": "SET_RISK_GEAR",
                "symbol": None,
                "detail": f"Risk gear mode set to {clean} ({reason})",
            })
        return self.status_snapshot(now=ts)

    def _protection_cfg(self, symbol: str, risk_multiplier: Decimal) -> dict[str, Decimal]:
        with self._lock:
            lwr = bool(self._demo_high_growth.enabled and self._demo_high_growth.let_winners_run)
        cfg = _default_protection_params(symbol, risk_multiplier, let_winners_run=lwr)
        if symbol in self._protection_overrides:
            for k, v in self._protection_overrides[symbol].items():
                if k in cfg:
                    cfg[k] = Decimal(v)
        return cfg

    def _make_valve_request_and_clear(
        self,
        *,
        intent: ActionIntent,
        strategy_id: str,
        timeframe: str,
        label: str,
        reason: str,
        bid: Decimal,
        ask: Decimal,
        total_eq: Decimal,
        peak_eq: Decimal,
        position_side: Side | None = None,
        scope_id: str | None = None,
        now: datetime,
    ) -> ValveDecision:
        ev_id = f"ev-{self._cycle_seq}-{intent.instrument_id.lower()}"
        fact_payload: dict[str, Any] = {
            "new_risk": self._governance_mode == GOVERNANCE_ACTIVE,
            "management": self._governance_mode != GOVERNANCE_STOPPED,
            "equity": decimal_text(total_eq),
            "peak_equity": decimal_text(peak_eq),
            "bid": decimal_text(bid),
            "ask": decimal_text(ask),
        }
        if position_side is not None:
            fact_payload["position_side"] = position_side.value
        fact = DecisionFact(
            fact_id=f"observed-{self._cycle_seq}",
            label="Observed market and account state",
            value=canonical_bytes(fact_payload).decode("utf-8"),
            evidence_ids=(ev_id,),
        )
        ev = EvidenceReference(
            evidence_id=ev_id,
            kind=EvidenceKind.OBSERVATION,
            producer_id="autonomous-ai-trader",
            content_sha256=content_digest(fact_payload),
            observed_at=now,
        )
        option = ActionOption(intent.action_ref, strategy_id, timeframe, label, intent)
        req = DecisionRequest(
            request_id=f"auto-req-{self._cycle_seq}-{intent.action_ref}",
            opportunity_set_id=f"auto-set-{self._cycle_seq}",
            state=intent.source_state,
            options=(option,),
            facts=(fact,),
            evidence=(ev,),
        )
        # Lightweight proposal object bound to the exact AI / deterministic protection intent
        from cas_forex_revamp.contracts import DecisionProvenance, DecisionResult, DecisionSelection

        sel = DecisionSelection(
            request_id=req.request_id,
            opportunity_set_id=req.opportunity_set_id,
            source_state_id=req.state.state_id,
            selected_action_ref=intent.action_ref,
            reason=f"ID=0{intent.action_ref} {reason}"[:240],
            evidence_ids=(ev_id,),
        )
        res = DecisionResult(
            decision_id=f"auto-dec-{self._cycle_seq}-{intent.action_ref}",
            selection=sel,
            provenance=DecisionProvenance(
                origin=DecisionOrigin.OWNER_REVIEWED if intent.origin is DecisionOrigin.OWNER_REVIEWED else DecisionOrigin.ACTUAL_MODEL,
                adapter_id="autonomous-ai-trader",
                request_sha256=content_digest(req),
                response_sha256=content_digest(sel),
                prompt_version="frontier-v2",
                started_at=now,
                completed_at=now,
                model_id=None if intent.origin is DecisionOrigin.OWNER_REVIEWED else self._registry.active_entry.model_id,
                model_artifact_sha256=None if intent.origin is DecisionOrigin.OWNER_REVIEWED else self._registry.model_spec().artifact_sha256,
                inference_receipt_id=None if intent.origin is DecisionOrigin.OWNER_REVIEWED else f"auto-rcpt-{self._cycle_seq}",
            ),
        )

        class _ProposalBox:
            __slots__ = ("request", "result", "intent")

            def __init__(self, r: DecisionRequest, d: DecisionResult, i: ActionIntent) -> None:
                self.request = r
                self.result = d
                self.intent = i

        current_view = self._build_valve_view(
            total_eq=total_eq,
            peak_eq=peak_eq,
            new_risk_permission="ALLOWED" if self._governance_mode == GOVERNANCE_ACTIVE else "PAUSED",
            management_permission="STOPPED" if self._governance_mode == GOVERNANCE_STOPPED else "ALLOWED",
            scope_id=scope_id,
        )
        return self._valve_gate.require_admissible(
            _ProposalBox(req, res, intent), current_view=current_view, now=now
        )

    def _build_valve_view(
        self,
        *,
        total_eq: Decimal,
        peak_eq: Decimal,
        new_risk_permission: str,
        management_permission: str,
        scope_id: str | None = None,
    ) -> dict[str, Any]:
        bal_sum = Decimal("0")
        free_sum = Decimal("0")
        inventory: list[dict[str, Any]] = []
        has_venue_acct = False
        for broker_id, venue in self._router.venues.items():
            if isinstance(venue, Mt5PaperBrokerVenue) and venue.account is not None:
                if getattr(venue, "is_offline", False):
                    continue
                has_venue_acct = True
                bal_sum += venue.account.balance
                free_sum += venue.account.margin_free
                for pos in venue.positions:
                    inventory.append({
                        "broker_id": broker_id,
                        "ticket": pos.ticket,
                        "symbol": pos.symbol,
                        "side": pos.side.value,
                        "volume_lots": decimal_text(pos.volume_lots),
                        "stop_loss": (None if pos.stop_loss is None else decimal_text(pos.stop_loss)),
                        "take_profit": (None if pos.take_profit is None else decimal_text(pos.take_profit)),
                    })
            elif isinstance(venue, OandaPracticeFallbackVenue):
                if callable(getattr(self._router, "is_broker_offline", None)) and self._router.is_broker_offline(broker_id):
                    continue
                has_venue_acct = True
                bal_sum += venue.nav or Decimal("0")
                free_sum += venue.margin_available or Decimal("0")
                if venue.summary is not None and callable(getattr(venue, "positions", None)):
                    for pos in venue.positions(refresh=False):
                        inventory.append({
                            "broker_id": broker_id,
                            "ticket": pos.ticket,
                            "symbol": pos.symbol,
                            "side": pos.side.value,
                            "volume_lots": decimal_text(pos.volume_lots),
                            "stop_loss": (None if pos.stop_loss is None else decimal_text(pos.stop_loss)),
                            "take_profit": (None if pos.take_profit is None else decimal_text(pos.take_profit)),
                        })
        balance_val = bal_sum if has_venue_acct and bal_sum > Decimal("0") else total_eq
        margin_val = free_sum if has_venue_acct else total_eq
        router_dd = self._router.barbell.max_drawdown_pct
        eff_dd_lim = self._effective_drawdown_ceiling_pct()
        if router_dd > eff_dd_lim:
            raise ContractError(
                f"router max_drawdown_pct {decimal_text(router_dd)} exceeds effective {decimal_text(eff_dd_lim)} ceiling"
            )
        eff_dd_cap = min(router_dd, eff_dd_lim)
        return {
            "balance": decimal_text(balance_val),
            "equity": decimal_text(total_eq),
            "peak_equity": decimal_text(peak_eq),
            "available_margin": decimal_text(margin_val),
            "position_inventory": json.dumps(inventory, sort_keys=True),
            "scope_id": str(scope_id).strip() if (isinstance(scope_id, str) and scope_id.strip()) else "dual-shield-barbell",
            "policy": {
                "new_risk_permission": new_risk_permission,
                "management_permission": management_permission,
                "max_entry_quantity": "10000000",
                "max_drawdown_pct": decimal_text(eff_dd_cap),
            },
        }

    def _now(self, now: datetime | None = None) -> datetime:
        return utc_time(self._clock(), "now") if now is None else utc_time(now, "now")

    def _build_state_ref(self, now: datetime) -> StateReference:
        self._venue_seq += 1
        return StateReference(
            state_id=f"state-auto-{self._cycle_seq}-{self._venue_seq}",
            scope=self._scope,
            version=self._venue_seq,
            observed_at=now,
            valid_until=now + timedelta(seconds=30),
            venue_sequence=self._venue_seq,
        )

    def _estimate_broker_closed_pnl(
        self,
        meta: Mapping[str, Any],
        *,
        venue: Mt5PaperBrokerVenue,
        quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
    ) -> Decimal:
        raw_profit = meta.get("profit")
        pnl_dec = Decimal("0")
        if raw_profit is not None and str(raw_profit).strip() != "":
            try:
                parsed = Decimal(str(raw_profit).strip())
                if parsed.is_finite():
                    pnl_dec = parsed
            except (ValueError, TypeError, ArithmeticError):
                pnl_dec = Decimal("0")

        if pnl_dec == Decimal("0"):
            sym = str(meta.get("symbol") or "").strip()
            side_str = str(meta.get("side") or "").strip().upper()
            raw_entry = meta.get("entry_price")
            raw_sl = meta.get("stop_loss")
            raw_lots = meta.get("volume_lots", "1")
            try:
                entry_px = (
                    Decimal(str(raw_entry).strip())
                    if raw_entry is not None and str(raw_entry).strip() != ""
                    else None
                )
                exit_px: Decimal | None = None
                if quotes is not None and sym in quotes:
                    q_bid, q_ask = quotes[sym]
                    exit_px = Decimal(str(q_bid)) if side_str == Side.BUY.value else Decimal(str(q_ask))
                else:
                    try:
                        tick = venue._transport.symbol_tick(sym)
                        exit_px = tick.bid if side_str == Side.BUY.value else tick.ask
                    except Exception as exc:
                        logger.debug("closed ticket %s tick fallback unavailable: %s", sym, type(exc).__name__)
                        exit_px = None
                if exit_px is None and raw_sl is not None and str(raw_sl).strip() != "":
                    exit_px = Decimal(str(raw_sl).strip())
                lots_dec = (
                    Decimal(str(raw_lots).strip())
                    if raw_lots is not None and str(raw_lots).strip() != ""
                    else Decimal("0")
                )
                if (
                    entry_px is not None
                    and exit_px is not None
                    and entry_px.is_finite()
                    and exit_px.is_finite()
                    and entry_px > Decimal("0")
                    and exit_px > Decimal("0")
                    and lots_dec.is_finite()
                    and lots_dec > Decimal("0")
                    and side_str in (Side.BUY.value, Side.SELL.value)
                ):
                    units = venue.margin_calculator.lots_to_units(lots_dec, symbol=sym)
                    diff = (exit_px - entry_px) if side_str == Side.BUY.value else (entry_px - exit_px)
                    conv = Decimal("1")
                    try:
                        _, q_ccy = venue.margin_calculator.split_symbol(sym)
                        if q_ccy != venue.margin_calculator.account_currency:
                            if quotes is not None:
                                conv = venue.margin_calculator.conversion_rate(q_ccy, quotes)
                            elif sym.startswith(venue.margin_calculator.account_currency) and exit_px > Decimal("0"):
                                conv = Decimal("1") / exit_px
                    except (ContractError, ArithmeticError, ValueError, TypeError):
                        conv = Decimal("1")
                    pnl_dec = diff * units * conv
            except (ContractError, ValueError, TypeError, ArithmeticError):
                pnl_dec = Decimal("0")

        return pnl_dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    def protect_open_positions(
        self,
        *,
        quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Protect open MT5 positions (50ms breakeven/trail & broker SL/TP close accounting)."""
        return self.evaluate_fast_protection(quotes=quotes, now=now)

    def _fast_in_recovery_mode_unlocked(
        self,
        total_eq: Decimal,
        *,
        equities: Mapping[str, Decimal] | None = None,
        offline_brokers: Sequence[str] | None = None,
    ) -> tuple[bool, Decimal | None]:
        """Zero-SQLite in-memory principal check for the 50ms stop-protection hot path."""
        ps_fast = self._principal_surplus_metrics(
            total_eq,
            equities=equities,
            offline_brokers=offline_brokers,
        )
        return bool(ps_fast["in_recovery_mode"]), ps_fast["configured_initial_capital_usd"]

    def evaluate_fast_protection(
        self,
        *,
        quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        now: datetime | None = None,
        _out_equity_bundle: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Instant Snap-to-Breakeven & Monotonic Trailing Stop across all open MT5 positions (0 vault SQLite I/O on hot path)."""
        ts = self._now(now)
        actions: list[dict[str, Any]] = []
        deferred_vault_closes: list[tuple[str, str, str, Decimal, str, Decimal, Decimal | None]] = []
        deferred_lab_closes: list[tuple[str, str, Side, Decimal, Decimal, Decimal | None]] = []
        deferred_p8_protections: list[
            tuple[str, str, TradeActionType, str, str, Side, Decimal, Decimal, Decimal, Decimal | None, str]
        ] = []
        deferred_p8_closes: list[
            tuple[str, str, ExecutionEventType, str, Side, Decimal, Decimal, Decimal, Decimal, bool]
        ] = []
        had_stale_close = False
        with self._lock:
            if self._governance_mode == GOVERNANCE_STOPPED:
                return actions
            eq_bundle_fast = self._router_equity_bundle_unlocked()
            if _out_equity_bundle is not None:
                _out_equity_bundle.update(eq_bundle_fast)
            equities = eq_bundle_fast["equities"]
            total_eq = eq_bundle_fast["total_eq"]
            eff_dd_eq_fast = eq_bundle_fast["eff_dd_eq"]
            peak_eq = eq_bundle_fast["eff_dd_peak"]
            in_rec_fast, fast_init_cap = self._fast_in_recovery_mode_unlocked(
                total_eq,
                equities=equities,
                offline_brokers=eq_bundle_fast["offline_brokers"],
            )
            _, _, risk_mult = self._quota.evaluate_new_risk(
                ActionKind.OPEN,
                now=ts,
                starting_equity=total_eq,
                in_recovery_mode=in_rec_fast,
            )
            if risk_mult <= Decimal("0"):
                risk_mult = Decimal("0.50")

            for broker_id, venue in list(self._router.venues.items()):
                if not isinstance(venue, Mt5PaperBrokerVenue) or venue.account is None:
                    continue
                already_synced = isinstance(self._router, DualShieldBrokerRouter) and isinstance(
                    venue._transport, Mt5SpoolBridgeTransport
                )
                if not already_synced:
                    try:
                        venue.probe()
                    except Exception as exc:
                        logger.warning("fast protection probe failed for %s: %s", broker_id, type(exc).__name__)
                        continue
                if getattr(venue, "is_offline", False):
                    continue

                for pos in venue.positions:
                    if pos.ticket in self._open_position_meta:
                        self._open_position_meta[pos.ticket]["profit"] = decimal_text(pos.profit)

                # 1. PROTECT OPEN POSITIONS FIRST (zero ledger/vault calls ahead of SL tightening)
                for pos in venue.positions:
                    sym = pos.symbol
                    if quotes and sym in quotes:
                        bid, ask = quotes[sym]
                    else:
                        try:
                            tick = venue._transport.symbol_tick(sym)
                            bid, ask = tick.bid, tick.ask
                        except Exception as exc:
                            logger.debug("symbol_tick unavailable for %s on %s: %s", sym, broker_id, type(exc).__name__)
                            continue
                    cfg = self._protection_cfg(sym, risk_mult)
                    t_sz = _tick_size(sym)
                    current_price = bid if pos.side is Side.BUY else ask
                    prev_peak = self._peak_favorable.get(pos.ticket, pos.price_open)
                    peak = max(prev_peak, current_price) if pos.side is Side.BUY else min(prev_peak, current_price)
                    self._peak_favorable[pos.ticket] = peak
                    excursion = (peak - pos.price_open) if pos.side is Side.BUY else (pos.price_open - peak)

                    stage = self._protection_stage.get(pos.ticket, "INITIAL_SL")
                    prev_meta = self._open_position_meta.get(pos.ticket, {})
                    init_sl_dist = _parse_positive_decimal_opt(prev_meta.get("initial_sl_distance"))
                    if init_sl_dist is None and stage == "INITIAL_SL" and pos.stop_loss is not None:
                        recon_sl = abs(pos.price_open - pos.stop_loss)
                        if recon_sl > Decimal("0"):
                            init_sl_dist = recon_sl
                    true_1r = init_sl_dist if init_sl_dist is not None else cfg["sl_distance"]
                    lwr_on = bool(self._demo_high_growth.enabled and self._demo_high_growth.let_winners_run)
                    live_spread_px = max(Decimal("0"), ask - bid)
                    eff_prot = _resolve_position_protection_thresholds(
                        cfg,
                        initial_sl_distance=true_1r,
                        tick_size=t_sz,
                        let_winners_run=lwr_on,
                        symbol=sym,
                        live_spread=live_spread_px,
                        current_excursion=excursion,
                    )
                    if self._adaptive_lab is not None:
                        self._adaptive_lab.on_open_position_tick_fast(
                            ticket=pos.ticket,
                            side=pos.side,
                            entry_price=pos.price_open,
                            initial_sl_distance=true_1r,
                            bid=bid,
                            ask=ask,
                        )
                        lab_prof = self._adaptive_lab.protection_profile_for_ticket(pos.ticket)
                    else:
                        lab_prof = None
                    candidate_sl: Decimal | None = None
                    new_stage = stage

                    # Multi-Stage Profit Ratchet (when adaptive_lab is active):
                    # Step 1 (+0.50R): cut downside risk by 65% (-0.35R) cleanly once
                    # Step 2 (+0.68R): lock fee-covered positive break-even strictly above spread + commission
                    # Step 3 (+1.15R): lock >= +0.50R profit floor so +1.2R winners can never slip negative
                    eff_be_trig = eff_prot["be_trigger"]
                    if true_1r > Decimal("0") and self._adaptive_lab is not None:
                        early_be_pts = max(t_sz, (true_1r * Decimal("0.68")).quantize(t_sz, rounding=ROUND_HALF_UP))
                        eff_be_trig = min(eff_be_trig, early_be_pts)
                        if stage == "INITIAL_SL":
                            dr_trig_r = min(
                                lab_prof["derisk_trigger_r"] if lab_prof is not None else Decimal("0.50"),
                                Decimal("0.50"),
                            )
                            dr_rem_r = min(
                                abs(lab_prof["derisk_stop_r"]) if lab_prof is not None else Decimal("0.35"),
                                Decimal("0.35"),
                            )
                            dr_trig_pts = max(t_sz, (true_1r * dr_trig_r).quantize(t_sz, rounding=ROUND_HALF_UP))
                            dr_rem_pts = max(t_sz, (true_1r * dr_rem_r).quantize(t_sz, rounding=ROUND_HALF_UP))
                            if dr_trig_pts <= excursion < eff_be_trig:
                                dr_sl = (
                                    (pos.price_open - dr_rem_pts).quantize(t_sz, rounding=ROUND_HALF_UP)
                                    if pos.side is Side.BUY
                                    else (pos.price_open + dr_rem_pts).quantize(t_sz, rounding=ROUND_HALF_UP)
                                )
                                if pos.side is Side.BUY and dr_sl < bid - t_sz and (pos.stop_loss is None or dr_sl > pos.stop_loss):
                                    candidate_sl = dr_sl
                                    new_stage = "DERISKED_STEP1"
                                elif pos.side is Side.SELL and dr_sl > ask + t_sz and (pos.stop_loss is None or dr_sl < pos.stop_loss):
                                    candidate_sl = dr_sl
                                    new_stage = "DERISKED_STEP1"

                    if excursion >= eff_be_trig:
                        be_sl = (
                            (pos.price_open + eff_prot["be_offset"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                            if pos.side is Side.BUY
                            else (pos.price_open - eff_prot["be_offset"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                        )
                        if pos.side is Side.BUY and be_sl < bid - t_sz and (pos.stop_loss is None or be_sl > pos.stop_loss):
                            candidate_sl = be_sl
                            new_stage = "BREAKEVEN_LOCKED"
                        elif pos.side is Side.SELL and be_sl > ask + t_sz and (pos.stop_loss is None or be_sl < pos.stop_loss):
                            candidate_sl = be_sl
                            new_stage = "BREAKEVEN_LOCKED"

                    if true_1r > Decimal("0") and self._adaptive_lab is not None:
                        mid_lock_trig = max(t_sz, (true_1r * Decimal("1.15")).quantize(t_sz, rounding=ROUND_HALF_UP))
                        if excursion >= mid_lock_trig:
                            mid_lock_pts = max(
                                eff_prot["be_offset"],
                                (true_1r * Decimal("0.50")).quantize(t_sz, rounding=ROUND_HALF_UP),
                            )
                            mid_sl = (
                                (pos.price_open + mid_lock_pts).quantize(t_sz, rounding=ROUND_HALF_UP)
                                if pos.side is Side.BUY
                                else (pos.price_open - mid_lock_pts).quantize(t_sz, rounding=ROUND_HALF_UP)
                            )
                            if pos.side is Side.BUY and mid_sl < bid - t_sz:
                                floor_mid = candidate_sl if candidate_sl is not None else pos.stop_loss
                                if floor_mid is None or mid_sl > floor_mid:
                                    candidate_sl = mid_sl
                                    new_stage = "TRAILING_ACTIVE"
                            elif pos.side is Side.SELL and mid_sl > ask + t_sz:
                                ceil_mid = candidate_sl if candidate_sl is not None else pos.stop_loss
                                if ceil_mid is None or mid_sl < ceil_mid:
                                    candidate_sl = mid_sl
                                    new_stage = "TRAILING_ACTIVE"

                    if excursion >= eff_prot["trail_activation"]:
                        trail_sl = (
                            (peak - eff_prot["trail_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                            if pos.side is Side.BUY
                            else (peak + eff_prot["trail_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                        )
                        if pos.side is Side.BUY and trail_sl < bid - t_sz:
                            floor_sl = candidate_sl if candidate_sl is not None else pos.stop_loss
                            if floor_sl is None or trail_sl > floor_sl:
                                candidate_sl = trail_sl
                                new_stage = "TRAILING_ACTIVE"
                        elif pos.side is Side.SELL and trail_sl > ask + t_sz:
                            ceil_sl = candidate_sl if candidate_sl is not None else pos.stop_loss
                            if ceil_sl is None or trail_sl < ceil_sl:
                                candidate_sl = trail_sl
                                new_stage = "TRAILING_ACTIVE"

                    resolved_sl_dist = init_sl_dist if init_sl_dist is not None else cfg["sl_distance"]
                    self._open_position_meta[pos.ticket] = {
                        **prev_meta,
                        "ticket": pos.ticket,
                        "broker_id": broker_id,
                        "symbol": sym,
                        "side": pos.side.value,
                        "volume_lots": decimal_text(pos.volume_lots),
                        "entry_price": decimal_text(pos.price_open),
                        "stop_loss": None if pos.stop_loss is None else decimal_text(pos.stop_loss),
                        "take_profit": None if pos.take_profit is None else decimal_text(pos.take_profit),
                        "profit": decimal_text(pos.profit),
                        "protection_stage": stage,
                        "initial_sl_distance": decimal_text(resolved_sl_dist),
                    }

                    if candidate_sl is None:
                        continue

                    self._cycle_seq += 1
                    st_ref = self._build_state_ref(ts)
                    action_ref = f"protect-{pos.ticket}-{self._cycle_seq}"
                    intent = ActionIntent(
                        intent_id=f"intent-{action_ref}",
                        scope=self._scope,
                        decision_id=f"dec-{action_ref}",
                        opportunity_id=f"opp-{sym.lower()}-{self._cycle_seq}",
                        action_ref=action_ref,
                        source_state=st_ref,
                        kind=ActionKind.AMEND_STOP,
                        instrument_id=sym,
                        origin=DecisionOrigin.ACTUAL_MODEL,
                        created_at=ts,
                        expires_at=st_ref.valid_until,
                        target_id=pos.ticket,
                        target_version=1,
                        stop_price=candidate_sl,
                        take_profit_price=pos.take_profit,
                    )
                    try:
                        dec = self._make_valve_request_and_clear(
                            intent=intent,
                            strategy_id="fast-protection-trail",
                            timeframe="50ms",
                            label=f"{new_stage} SL->{decimal_text(candidate_sl)}",
                            reason=f"Instant {new_stage} tightening SL to {decimal_text(candidate_sl)}",
                            bid=bid,
                            ask=ask,
                            total_eq=eff_dd_eq_fast,
                            peak_eq=peak_eq,
                            position_side=pos.side,
                            scope_id=eq_bundle_fast.get("eff_dd_scope"),
                            now=ts,
                        )
                        order = OrderIntent.from_action_intent(intent, symbol=sym, position_ticket=pos.ticket)
                        self._router.execute_management(broker_id, order, valve_decision=dec)
                        self._protection_stage[pos.ticket] = new_stage
                        self._open_position_meta[pos.ticket]["stop_loss"] = decimal_text(candidate_sl)
                        self._open_position_meta[pos.ticket]["protection_stage"] = new_stage
                        if self._telegram_notifier is not None:
                            try:
                                self._telegram_notifier.notify_breakeven_locked(
                                    execution_mode=str(self._router.execution_mode),
                                    broker_id=broker_id,
                                    symbol=sym,
                                    ticket=str(pos.ticket),
                                    new_stop_loss=decimal_text(candidate_sl),
                                    stage=new_stage,
                                )
                            except Exception as exc_tg_be:
                                logger.warning("Telegram protection alert skipped: %s", type(exc_tg_be).__name__)
                        if self._phase8_bridge is not None:
                            p8_act = (
                                TradeActionType.MOVE_BREAKEVEN
                                if new_stage == "BREAKEVEN_LOCKED"
                                else TradeActionType.TRAIL_STOP
                            )
                            deferred_p8_protections.append((
                                broker_id,
                                sym,
                                p8_act,
                                str(intent.intent_id),
                                str(pos.ticket),
                                pos.side,
                                pos.volume_lots,
                                current_price,
                                candidate_sl,
                                pos.take_profit,
                                f"Instant {new_stage} SL->{decimal_text(candidate_sl)}",
                            ))
                        actions.append({
                            "ticket": pos.ticket,
                            "broker_id": broker_id,
                            "symbol": sym,
                            "stage": new_stage,
                            "new_stop_loss": decimal_text(candidate_sl),
                            "take_profit": None if pos.take_profit is None else decimal_text(pos.take_profit),
                            "valve_score": decimal_text(Decimal(f"{dec.mlp_score:.8f}")),
                        })
                    except Exception as exc:
                        self._veto_count += 1
                        logger.warning("fast protection AMEND_STOP refused for %s: %s", pos.ticket, type(exc).__name__)

                # 2. Record broker-closed stale tickets into quota AFTER open positions are protected
                live_tickets = {p.ticket for p in venue.positions}
                for stale_tkt in [
                    t for t, meta in self._open_position_meta.items()
                    if meta.get("broker_id") == broker_id and t not in live_tickets
                ]:
                    meta = self._open_position_meta.get(stale_tkt)
                    if isinstance(meta, Mapping):
                        sym_closed = str(meta.get("symbol") or "").strip()
                        if sym_closed:
                            pnl_dec = self._estimate_broker_closed_pnl(
                                meta, venue=venue, quotes=quotes
                            )
                            safe_ticket = re.sub(r"[^A-Za-z0-9_.-]", "-", str(stale_tkt))[:64]
                            if not safe_ticket or not safe_ticket[0].isalnum():
                                safe_ticket = f"tkt-{safe_ticket}"[:64]
                            try:
                                eq_map_post = self._router.equities()
                                eq_post = self._router.barbell.total_equity(eq_map_post)
                                in_rec_post, cap_post = self._fast_in_recovery_mode_unlocked(
                                    eq_post, equities=eq_map_post
                                )
                                closed_stage = self._protection_stage.get(
                                    stale_tkt, str(meta.get("protection_stage") or "INITIAL_SL")
                                )
                                closed_init_sl = _parse_positive_decimal_opt(meta.get("initial_sl_distance"))
                                closed_peak_r: Decimal | None = None
                                if closed_init_sl is not None and stale_tkt in self._peak_favorable:
                                    try:
                                        ep_closed = Decimal(str(meta.get("entry_price") or "0"))
                                        pk_closed = self._peak_favorable[stale_tkt]
                                        side_closed_u = str(meta.get("side") or "BUY").strip().upper()
                                        exc_closed = (
                                            (pk_closed - ep_closed)
                                            if side_closed_u == Side.BUY.value
                                            else (ep_closed - pk_closed)
                                        )
                                        if exc_closed > Decimal("0"):
                                            closed_peak_r = exc_closed / closed_init_sl
                                    except (InvalidOperation, ValueError, TypeError, ArithmeticError):
                                        closed_peak_r = None
                                is_scratch_close = _is_breakeven_scratch_close(
                                    pnl_usd=pnl_dec,
                                    protection_stage=closed_stage,
                                    starting_equity_usd=eq_post if eq_post > Decimal("0") else None,
                                    peak_excursion_r=closed_peak_r,
                                )
                                q_closed = self._quota.record_realized_trade(
                                    pnl_dec,
                                    symbol=sym_closed,
                                    ticket=safe_ticket,
                                    trade_id=safe_ticket,
                                    broker_id=broker_id,
                                    starting_equity=eq_post if eq_post > Decimal("0") else None,
                                    now=ts,
                                    in_recovery_mode=in_rec_post,
                                    is_breakeven_scratch=is_scratch_close,
                                )
                                had_stale_close = True
                                if (
                                    pnl_dec < Decimal("0")
                                    and not is_scratch_close
                                    and self._demo_high_growth.enabled
                                    and self._demo_high_growth.post_loss_cooldown_seconds > 0
                                ):
                                    self._symbol_loss_cooldown_until[sym_closed] = ts + timedelta(
                                        seconds=self._demo_high_growth.post_loss_cooldown_seconds
                                    )
                                if self._phase8_bridge is not None:
                                    raw_side_c = str(meta.get("side") or "BUY").strip().upper()
                                    side_c = Side.SELL if raw_side_c == Side.SELL.value else Side.BUY
                                    try:
                                        lots_c = max(Decimal("0.01"), Decimal(str(meta.get("volume_lots", "0.01"))))
                                    except (InvalidOperation, ValueError, TypeError):
                                        lots_c = Decimal("0.01")
                                    try:
                                        px_c = max(Decimal("0.00"), Decimal(str(meta.get("entry_price", "1"))))
                                    except (InvalidOperation, ValueError, TypeError):
                                        px_c = Decimal("1.00")
                                    ev_t_c = ExecutionEventType.TP_HIT if pnl_dec > Decimal("0") else ExecutionEventType.SL_HIT
                                    deferred_p8_closes.append((
                                        broker_id,
                                        sym_closed,
                                        ev_t_c,
                                        safe_ticket,
                                        side_c,
                                        lots_c,
                                        px_c,
                                        pnl_dec,
                                        eq_post,
                                        is_scratch_close,
                                    ))
                                raw_side_lab = str(meta.get("side") or "BUY").strip().upper()
                                side_lab = Side.SELL if raw_side_lab == Side.SELL.value else Side.BUY
                                deferred_lab_closes.append((
                                    safe_ticket,
                                    sym_closed,
                                    side_lab,
                                    pnl_dec,
                                    eq_post,
                                    cap_post if cap_post is not None else fast_init_cap,
                                ))
                                if pnl_dec > Decimal("0"):
                                    deferred_vault_closes.append((
                                        safe_ticket,
                                        sym_closed,
                                        broker_id,
                                        pnl_dec,
                                        str(q_closed.get("session_date", "")),
                                        eq_post,
                                        cap_post if cap_post is not None else fast_init_cap,
                                    ))
                                if q_closed["status"] in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED):
                                    self._current_focus_status = (
                                        f"RESEARCH_RESPITE: Profits Banked ({q_closed['realized_net_pnl_usd']} USD · "
                                        f"Floor {q_closed['protected_profit_floor_usd']} USD) · "
                                        f"Observing {self._top_watch_symbol or '20 MARKETS'}"
                                    )
                                if self._telegram_notifier is not None:
                                    try:
                                        self._telegram_notifier.notify_trade_closed(
                                            execution_mode=str(self._router.execution_mode),
                                            broker_id=broker_id,
                                            symbol=sym_closed,
                                            ticket=safe_ticket,
                                            realized_pnl_usd=decimal_text(pnl_dec),
                                            reason=str(q_closed.get("status", "CLOSED")),
                                        )
                                        if q_closed["status"] == QUOTA_STATUS_PROFIT_FLOOR_LOCKED:
                                            self._telegram_notifier.notify_profit_floor_locked(
                                                execution_mode=str(self._router.execution_mode),
                                                realized_net_pnl_usd=q_closed.get("realized_net_pnl_usd", "0"),
                                                protected_floor_usd=q_closed.get("protected_profit_floor_usd", "0"),
                                                session_date=str(q_closed.get("session_date", "")),
                                            )
                                    except Exception as exc_tg_cl:
                                        logger.warning("Telegram close notification skipped: %s", type(exc_tg_cl).__name__)
                            except ContractError as exc:
                                logger.warning(
                                    "fast protection close accounting skipped for %s: %s",
                                    safe_ticket,
                                    type(exc).__name__,
                                )
                    self._open_position_meta.pop(stale_tkt, None)
                    self._peak_favorable.pop(stale_tkt, None)
                    self._protection_stage.pop(stale_tkt, None)

        # 3. OUTSIDE self._lock: dispatch Phase 8 protective/close events & flush closed-trade vault sweeps
        if self._phase8_bridge is not None and (deferred_p8_protections or deferred_p8_closes):
            for (
                brk_p,
                sym_p,
                act_p,
                oid_p,
                tkt_p,
                side_p,
                lots_p,
                px_p,
                sl_p,
                tp_p,
                rsn_p,
            ) in deferred_p8_protections:
                try:
                    self._phase8_bridge.dispatch_protective_action(
                        broker_id=self._resolve_phase8_broker_id(brk_p),
                        symbol=sym_p,
                        action=act_p,
                        order_id=oid_p,
                        position_ticket=tkt_p,
                        side=side_p,
                        quantity_lots=lots_p,
                        price=px_p,
                        stop_loss=sl_p,
                        take_profit=tp_p,
                        reason=rsn_p,
                        now_utc=ts,
                    )
                except Exception as exc_p8p:
                    logger.warning("phase8 protective dispatch skipped for %s: %s", tkt_p, type(exc_p8p).__name__)
            for brk_c, sym_c, evt_c, tkt_c, side_c, lots_c, px_c, pnl_c, eq_c, scratch_c in deferred_p8_closes:
                try:
                    self._phase8_bridge.record_broker_fill_or_close(
                        broker_id=self._resolve_phase8_broker_id(brk_c),
                        symbol=sym_c,
                        event_type=evt_c,
                        event_id=f"close-{tkt_c}-{int(ts.timestamp() * 1000)}",
                        order_id=f"ord-{tkt_c}",
                        position_ticket=tkt_c,
                        side=side_c,
                        quantity_lots=lots_c,
                        price=px_c,
                        realized_pnl_usd=pnl_c,
                        current_equity_usd=eq_c if eq_c > Decimal("0") else None,
                        is_breakeven_scratch=scratch_c,
                        now_utc=ts,
                    )
                except Exception as exc_p8c:
                    logger.warning("phase8 close publish skipped for %s: %s", tkt_c, type(exc_p8c).__name__)
        if had_stale_close and self._profit_vault is not None:
            try:
                comp_cap = self._compounding_starting_principal_ro()
                for t_id, sym_c, brk_c, pnl_c, sdate_c, eq_c, cap_c in deferred_vault_closes:
                    eff_cap_c = cap_c if cap_c is not None else comp_cap
                    econ_eq_c = eq_c + self._cached_settled_disbursed_usd
                    self._sync_vault_sweep_ratio_for_write(econ_eq_c)
                    self._profit_vault.record_realized_close(
                        trade_id=t_id,
                        symbol=sym_c,
                        broker_id=brk_c,
                        realized_net_usd=pnl_c,
                        occurred_at=ts,
                        session_date=sdate_c,
                        total_equity_usd=eq_c,
                        initial_capital_usd=eff_cap_c,
                    )
                self.sync_session_profit_to_vault(now=ts)
            except Exception as exc_vsync:
                with self._lock:
                    self._last_vault_sync_error = type(exc_vsync).__name__
                logger.warning("fast protection post-lock vault sync deferred: %s", type(exc_vsync).__name__)
        if deferred_lab_closes and self._adaptive_lab is not None:
            for l_tkt, l_sym, l_side, l_pnl, l_eq, l_cap in deferred_lab_closes:
                try:
                    eff_p_cap = l_cap if (l_cap is not None and l_cap > Decimal("0")) else Decimal("200000.00")
                    sw_r = Decimal("0.00") if self._demo_high_growth.enabled else Decimal("0.50")
                    self._adaptive_lab.record_trade_close(
                        source_channel="LIVE_DEMO",
                        trade_id=l_tkt,
                        symbol=l_sym,
                        side=l_side,
                        net_pnl_usd=l_pnl,
                        current_equity_usd=l_eq if l_eq > Decimal("0") else eff_p_cap,
                        starting_principal_usd=eff_p_cap,
                        vault_sweep_ratio=sw_r,
                        now=ts,
                    )
                except Exception as exc_lab_cl:
                    logger.warning("adaptive lab close attribution skipped for %s: %s", l_tkt, type(exc_lab_cl).__name__)
        return actions

    def _collect_market_quotes(
        self,
        stream_envelope: Mapping[str, Any] | None,
        index_stream: Mapping[str, Any] | None,
        mt5_quotes: Mapping[str, tuple[Decimal, Decimal]] | None,
    ) -> dict[str, dict[str, Any]]:
        markets: dict[str, dict[str, Any]] = {}
        if isinstance(stream_envelope, Mapping):
            for item in stream_envelope.get("streams") or []:
                if isinstance(item, Mapping) and isinstance(item.get("pair"), str):
                    markets[item["pair"]] = dict(item)
        if isinstance(index_stream, Mapping):
            for item in index_stream.get("markets") or []:
                if isinstance(item, Mapping) and isinstance(item.get("pair"), str):
                    markets[item["pair"]] = dict(item)
        if mt5_quotes:
            for sym, (bid, ask) in mt5_quotes.items():
                self._tick_history.setdefault(sym, deque(maxlen=64)).append((bid, ask))
                if sym not in markets:
                    markets[sym] = {
                        "pair": sym,
                        "bid": decimal_text(bid),
                        "ask": decimal_text(ask),
                        "candles_m1": [],
                    }
                else:
                    markets[sym]["bid"] = decimal_text(bid)
                    markets[sym]["ask"] = decimal_text(ask)
        return markets

    def _detect_candidate_setup(
        self,
        markets: Mapping[str, Mapping[str, Any]],
        *,
        fast_tick: bool,
    ) -> tuple[str, Side, Decimal, Decimal, str] | None:
        # Prioritize NAS100 & US30 first when momentum burst exceeds spread filter cleanly
        ordered_syms = list(INDEX_INSTRUMENTS) + [s for s in markets if s not in INDEX_INSTRUMENTS]
        for sym in ordered_syms:
            info = markets.get(sym)
            if not info:
                continue
            try:
                bid = Decimal(str(info["bid"]))
                ask = Decimal(str(info["ask"]))
            except (KeyError, ValueError, TypeError, ArithmeticError) as exc:
                logger.debug("skipping malformed market quote for %s: %s", sym, type(exc).__name__)
                continue
            if ask <= bid:
                continue
            spread = ask - bid
            params = self._protection_cfg(sym, Decimal("1"))

            # 1) Fast-tick momentum burst detection on direct MT5 ticks
            hist = list(self._tick_history.get(sym, ()))
            if len(hist) >= 3:
                mids = [(b + a) / Decimal("2") for b, a in hist[-5:]]
                burst = mids[-1] - mids[0]
                expected_min_burst = spread * Decimal("3") if sym in INDEX_INSTRUMENTS else spread * Decimal("4")
                if abs(burst) >= expected_min_burst and spread <= params["sl_distance"] * Decimal("0.25"):
                    side = Side.BUY if burst > Decimal("0") else Side.SELL
                    return sym, side, bid, ask, f"50ms burst delta={decimal_text(burst)} > spread-gate={decimal_text(expected_min_burst)}"

            if fast_tick and sym not in INDEX_INSTRUMENTS:
                continue

            # 2) M1 EMA trend setup when candles are available
            candles = info.get("candles_m1") or []
            if len(candles) >= 5:
                closes = [Decimal(str(c["c"])) for c in candles[-20:] if isinstance(c, Mapping) and "c" in c]
                if len(closes) >= 5:
                    fast_ema = _compute_ema(closes[-5:], 3)
                    slow_ema = _compute_ema(closes, min(len(closes), 14))
                    if fast_ema is not None and slow_ema is not None and spread <= params["sl_distance"] * Decimal("0.25"):
                        diff = fast_ema - slow_ema
                        threshold = _tick_size(sym) * (Decimal("50") if sym in INDEX_INSTRUMENTS else Decimal("3"))
                        if abs(diff) >= threshold:
                            side = Side.BUY if diff > Decimal("0") else Side.SELL
                            return sym, side, bid, ask, f"EMA fast-slow delta={decimal_text(diff)}"
        return None

    def _compute_quantity(
        self,
        *,
        symbol: str,
        side: Side,
        bid: Decimal,
        ask: Decimal,
        sl_price: Decimal,
        total_equity: Decimal,
        risk_multiplier: Decimal,
        quotes_map: Mapping[str, tuple[Decimal, Decimal]],
    ) -> Decimal:
        entry = ask if side is Side.BUY else bid
        stop_dist = abs(entry - sl_price)
        if stop_dist <= Decimal("0") or total_equity <= Decimal("0"):
            raise ContractError("non-positive stop distance or equity for sizing")
        online_eq_map = (
            self._router.online_equities()
            if callable(getattr(self._router, "online_equities", None))
            else self._router.equities()
        )
        eff_eq = (
            self._router.barbell.effective_total_equity(online_eq_map)
            if hasattr(self._router.barbell, "effective_total_equity")
            else total_equity
        )
        if (
            eff_eq <= Decimal("0")
            and callable(getattr(self._router, "offline_brokers", None))
            and self._router.offline_brokers()
        ):
            raise ContractError("no online verified broker equity available for sizing")
        active_mt5: tuple[str, Mt5PaperBrokerVenue] | None = None
        first_mt5: Mt5PaperBrokerVenue | None = None
        active_oanda_eq: Decimal | None = None
        for bid_id in self._router.priority_order:
            venue = self._router.venues.get(bid_id)
            if isinstance(venue, Mt5PaperBrokerVenue):
                if first_mt5 is None:
                    first_mt5 = venue
                if venue.account is not None and not getattr(venue, "is_offline", False) and active_mt5 is None:
                    active_mt5 = (bid_id, venue)
            elif isinstance(venue, OandaPracticeFallbackVenue) and active_oanda_eq is None:
                oa_eq = online_eq_map.get(bid_id)
                if oa_eq is not None and oa_eq > Decimal("0"):
                    active_oanda_eq = oa_eq
        barbell_eq = min(total_equity, eff_eq) if eff_eq > Decimal("0") else total_equity
        target_venue_eq: Decimal | None = None
        if active_mt5 is not None:
            mt5_id, mt5_venue = active_mt5
            target_venue_eq = online_eq_map.get(mt5_id)
            if target_venue_eq is None and mt5_venue.account is not None:
                target_venue_eq = mt5_venue.account.equity
        elif active_oanda_eq is not None:
            target_venue_eq = active_oanda_eq
        sizing_equity = (
            min(barbell_eq, target_venue_eq)
            if (target_venue_eq is not None and target_venue_eq > Decimal("0"))
            else barbell_eq
        )
        constitutional_max_budget = (sizing_equity * self._effective_stop_risk_ceiling_pct()) / Decimal("100")
        budget = min(
            self._router.barbell.max_stop_risk_amount(sizing_equity) * risk_multiplier,
            constitutional_max_budget,
        )
        calc_venue = active_mt5[1] if active_mt5 is not None else first_mt5
        if calc_venue is not None:
            csize = calc_venue.margin_calculator.contract_size_for(symbol)
        else:
            csize = (
                MT5_GOLD_CONTRACT_SIZE
                if symbol == "XAUUSD"
                else (MT5_INDEX_CONTRACT_SIZE if symbol in INDEX_INSTRUMENTS else MT5_CONTRACT_SIZE)
            )
        step_units = csize * MT5_VOLUME_STEP
        max_units_cap = csize * MT5_MAX_VOLUME_DEFAULT
        with localcontext() as ctx:
            ctx.prec = 40
            raw_units = min(budget / stop_dist, max_units_cap)
            # Also honor the active MT5 venue's max_lots cap, margin level floor (>= 1000%), & barbell sleeve cap.
            if active_mt5 is not None and symbol in quotes_map:
                bid_id, venue = active_mt5
                acct = venue.account
                if acct is not None:
                    v_max_lots = getattr(venue, "_max_lots", MT5_MAX_VOLUME_DEFAULT)
                    raw_units = min(raw_units, v_max_lots * csize)
                    min_ml = venue.min_margin_level_pct
                    max_used_ml = (acct.equity * Decimal("100")) / max(min_ml, Decimal("100"))
                    sleeve_lim = self._router.barbell.share_for(bid_id) * barbell_eq
                    rem_margin = min(
                        max(Decimal("0"), max_used_ml - acct.margin),
                        max(Decimal("0"), sleeve_lim - acct.margin),
                        max(Decimal("0"), acct.margin_free),
                    ) * Decimal("0.95")
                    one_step_margin = venue.margin_calculator.required_margin(symbol, side, step_units, quotes_map)
                    if one_step_margin > Decimal("0"):
                        max_margin_units = (rem_margin / one_step_margin) * step_units
                        raw_units = min(raw_units, max_margin_units)
            steps = (raw_units / step_units).to_integral_value(rounding=ROUND_FLOOR)
        qty = max(csize * MT5_MIN_VOLUME, steps * step_units)
        # Verify exact Barbell stop risk never breaches 1.00% cap
        while qty > csize * MT5_MIN_VOLUME:
            risk = self._router.barbell.stop_loss_risk(
                symbol=symbol, units=qty, entry_price=entry, stop_price=sl_price, quotes=quotes_map
            )
            if risk <= budget:
                break
            qty -= step_units
        return qty.normalize()

    def _build_correlation_price_history(
        self,
        markets: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, list[Decimal]]:
        """Build trailing Decimal price series per symbol (prefer >=7 M1 closes, else tick mids)."""
        history: dict[str, list[Decimal]] = {}
        seen_syms: set[str] = set()
        if isinstance(markets, Mapping):
            seen_syms.update(str(k) for k in markets.keys())
        seen_syms.update(self._tick_history.keys())
        for sym in seen_syms:
            closes: list[Decimal] = []
            info = markets.get(sym) if isinstance(markets, Mapping) else None
            if isinstance(info, Mapping):
                raw_bars = info.get("candles_m1") or ()
                for bar in list(raw_bars)[-50:]:
                    if isinstance(bar, Mapping):
                        raw_c = bar.get("c") if bar.get("c") is not None else bar.get("close")
                        if raw_c is None:
                            continue
                        c_px: Decimal | None = None
                        try:
                            c_px = Decimal(str(raw_c))
                        except (InvalidOperation, ValueError, TypeError):
                            c_px = None
                        if c_px is not None and c_px.is_finite() and c_px > Decimal("0"):
                            closes.append(c_px)
            if len(closes) >= 7:
                history[sym] = closes
                continue
            ticks = list(self._tick_history.get(sym, ()))[-50:]
            mids = [(b + a) / Decimal("2") for b, a in ticks if a >= b and (b + a) > Decimal("0")]
            if mids:
                history[sym] = mids
            elif closes:
                history[sym] = closes
        return history

    def _assess_setup_and_pyramid(
        self,
        markets: Mapping[str, Mapping[str, Any]],
        *,
        quotes_map: Mapping[str, tuple[Decimal, Decimal]],
        total_eq: Decimal,
        deployable_eq: Decimal,
        risk_mult: Decimal,
        fast_tick: bool,
        allow_cold_open: bool,
        peak_eq: Decimal | None = None,
        quota_snap: Mapping[str, Any] | None = None,
        raw_dial: Mapping[str, Any] | None = None,
        now: datetime | None = None,
    ) -> tuple[str, Side, Decimal, Decimal, str, str, bool, str | None, int] | None:
        """Scan watchlist with TrendRegimeDetector, House-Money ADD pyramiding, and correlation cap."""
        self._last_dial_skip_reason = None
        self._pending_lab_decision = None
        ordered_syms = list(INDEX_INSTRUMENTS) + [s for s in markets if s not in INDEX_INSTRUMENTS]
        open_meta_list = list(self._open_position_meta.values())
        known_open_tickets = {str(m.get("ticket", "")) for m in open_meta_list}
        for brk_id_chk, ven_chk in self._router.venues.items():
            if isinstance(ven_chk, Mt5PaperBrokerVenue) and ven_chk.account is not None and not getattr(ven_chk, "is_offline", False):
                for live_p in ven_chk.positions:
                    if str(live_p.ticket) not in known_open_tickets:
                        open_meta_list.append(
                            {
                                "ticket": str(live_p.ticket),
                                "broker_id": brk_id_chk,
                                "symbol": live_p.symbol,
                                "side": live_p.side.value,
                                "volume_lots": decimal_text(live_p.volume_lots),
                                "entry_price": decimal_text(live_p.price_open),
                                "stop_loss": decimal_text(live_p.stop_loss) if live_p.stop_loss is not None else None,
                                "protection_stage": self._protection_stage.get(str(live_p.ticket), "INITIAL_SL"),
                            }
                        )
                        known_open_tickets.add(str(live_p.ticket))
        corr_hist = self._build_correlation_price_history(markets)
        best_ratio = Decimal("-1")
        best_sym: str | None = None
        best_reg: str | None = None
        dial_cap_block: str | None = None

        # Update 49: When AdaptiveStrategyLab is bound and cold entries are allowed, evaluate all 20
        # watchlist markets fairly (ending G10 FX starvation), enforce G0 US Holiday/NY-09:30-Whipsaw
        # stand-aside shields, and rank S1..S4 + evolved active playbooks by Dual-Objective Bandit Utility.
        if self._adaptive_lab is not None and allow_cold_open:
            ts_eval = self._now(now)
            is_live_exec = str(self._router.execution_mode).strip().upper() == "LIVE"
            init_cap_eval = (
                self._resolve_initial_capital_usd(allow_vault_io=False)
                or self._explicit_initial_capital_usd
                or Decimal("200000.00")
            )
            dd_ratio_eval = (
                compute_drawdown_pct(total_eq, peak_eq) / Decimal("100")
                if (peak_eq is not None and peak_eq > Decimal("0") and total_eq > Decimal("0"))
                else Decimal("0.00")
            )
            ranked_cands = self._adaptive_lab.rank_market_candidates(
                markets=markets,
                tick_history=self._tick_history,
                regime_classifier=lambda m_seq, sp_v, sl_v: self._trend_detector.classify(
                    mids=m_seq, spread=sp_v, normal_sl_distance=sl_v
                ),
                default_sl_lookup=lambda s_id: self._protection_cfg(s_id, Decimal("1.00"))["sl_distance"],
                starting_balance_usd=init_cap_eval,
                current_equity_usd=total_eq if total_eq > Decimal("0") else init_cap_eval,
                vaulted_profit_usd=self._cached_settled_disbursed_usd,
                sweep_ratio=Decimal("0.00") if self._demo_high_growth.enabled else Decimal("0.50"),
                drawdown_ratio=dd_ratio_eval,
                user_risk_cap_pct=self._effective_stop_risk_ceiling_pct(),
                is_live_mode=is_live_exec,
                session_code=str((quota_snap or {}).get("session_date") or ""),
                cycle_id=f"cyc-{self._cycle_seq}",
                now=ts_eval,
            )
            for lab_cand in ranked_cands:
                c_sym = str(lab_cand.symbol or "")
                c_side = lab_cand.side
                if not c_sym or c_side is None or lab_cand.snapshot is None:
                    continue
                if fast_tick and c_sym not in INDEX_INSTRUMENTS:
                    continue
                # Strict 1 initial leg per symbol in tournament cold-open path (pyramid adds handled below)
                if any(m.get("symbol") == c_sym for m in open_meta_list):
                    continue
                if self._demo_high_growth.enabled and self._demo_high_growth.post_loss_cooldown_seconds > 0:
                    cd_u = self._symbol_loss_cooldown_until.get(c_sym)
                    if cd_u is not None and ts_eval < cd_u:
                        continue
                c_dial = (
                    self._resolve_master_dial_summary_unlocked(
                        regime=str(lab_cand.regime or REGIME_STRONG_TREND),
                        total_eq=deployable_eq if deployable_eq > Decimal("0") else total_eq,
                        peak_eq=peak_eq if peak_eq is not None else total_eq,
                        quota_snap=quota_snap or {},
                        raw_dial=raw_dial,
                        dd_curr_eq=total_eq,
                    )
                    if raw_dial is not None
                    else None
                )
                if c_dial is not None:
                    max_op_c = int(c_dial["max_open_trades"])
                    if self._demo_high_growth.enabled:
                        max_op_c = max(max_op_c, 3) if self._demo_high_growth.pyramiding_enabled else 1
                    if len(open_meta_list) >= max_op_c:
                        dial_cap_block = (
                            f"DIAL_MAX_OPEN_TRADES_REACHED ({len(open_meta_list)}>={max_op_c} "
                            f"at {c_dial['effective_risk_pct']}% {c_dial['effective_label']})"
                        )
                        continue
                corr_ok_c, corr_rsn_c = evaluate_correlation_cap(
                    candidate_symbol=c_sym,
                    candidate_side=c_side,
                    open_positions=open_meta_list,
                    price_history=corr_hist,
                    is_pyramid_add=False,
                )
                if not corr_ok_c:
                    if CORRELATED_OFFSET_BLOCKED_CODE in corr_rsn_c:
                        dial_cap_block = corr_rsn_c
                    continue
                self._pending_lab_decision = lab_cand
                self._last_evaluated_symbol = c_sym
                self._last_evaluated_regime = str(lab_cand.regime or REGIME_STRONG_TREND)
                self._top_watch_symbol = c_sym
                return (
                    c_sym,
                    c_side,
                    lab_cand.snapshot.bid,
                    lab_cand.snapshot.ask,
                    lab_cand.setup_note,
                    str(lab_cand.regime or REGIME_STRONG_TREND),
                    False,
                    None,
                    1,
                )
            # If AdaptiveStrategyLab explicitly stood aside across all cold opens (e.g. US Holiday / Dead Tape),
            # only allow valid House-Money pyramid adds on already-open breakeven-locked legs below.
            allow_cold_open = False

        for sym in ordered_syms:
            info = markets.get(sym)
            if not info:
                continue
            try:
                bid = Decimal(str(info["bid"]))
                ask = Decimal(str(info["ask"]))
            except (KeyError, ValueError, TypeError, ArithmeticError):
                continue
            if ask <= bid:
                continue
            spread = ask - bid
            if (
                allow_cold_open
                and self._demo_high_growth.enabled
                and now is not None
                and self._demo_high_growth.block_us_close_chop
                and sym in ("NAS100", "US30", "SPX500")
                and _is_us_equity_pre_close_chop(now)
                and not any(m.get("symbol") == sym for m in open_meta_list)
            ):
                dial_cap_block = (
                    f"DEMO_US_CLOSE_CHOP_GUARD ({sym}: 20:30-21:00 UTC pre-close chop filter)"
                )
                continue
            params = self._protection_cfg(sym, max(risk_mult, Decimal("0.50")))
            hist = list(self._tick_history.get(sym, ()))
            if len(hist) < 3:
                if fast_tick and sym not in INDEX_INSTRUMENTS:
                    continue
                continue
            mids = [(b + a) / Decimal("2") for b, a in hist[-50:]]
            regime_res = self._trend_detector.classify(
                mids=mids,
                spread=spread,
                normal_sl_distance=params["sl_distance"],
            )
            move_ratio = abs(mids[-1] - mids[0]) / max(spread, Decimal("0.000000001"))
            if move_ratio > best_ratio:
                best_ratio = move_ratio
                best_sym = sym
                best_reg = regime_res.regime
            if regime_res.regime in (REGIME_SPREAD_SPIKE, REGIME_CHOP_RANGE) or regime_res.direction is None:
                continue
            side = regime_res.direction
            regime_name = regime_res.regime
            setup_note = regime_res.reason

            if any(m.get("symbol") == sym and m.get("side") != side.value for m in open_meta_list):
                continue

            cand_dial = (
                self._resolve_master_dial_summary_unlocked(
                    regime=regime_name,
                    total_eq=deployable_eq if deployable_eq > Decimal("0") else total_eq,
                    peak_eq=peak_eq if peak_eq is not None else total_eq,
                    quota_snap=quota_snap or {},
                    raw_dial=raw_dial,
                    dd_curr_eq=total_eq,
                )
                if raw_dial is not None
                else None
            )
            if cand_dial is not None:
                max_open_cap = int(cand_dial["max_open_trades"])
                if self._demo_high_growth.enabled:
                    max_open_cap = max(max_open_cap, 3) if self._demo_high_growth.pyramiding_enabled else 1
                if len(open_meta_list) >= max_open_cap:
                    dial_cap_block = (
                        f"DIAL_MAX_OPEN_TRADES_REACHED ({len(open_meta_list)}>={max_open_cap} "
                        f"at {cand_dial['effective_risk_pct']}% {cand_dial['effective_label']})"
                    )
                    continue

            matching = [
                m for m in open_meta_list
                if m.get("symbol") == sym and m.get("side") == side.value
            ]
            if matching:
                if self._demo_high_growth.enabled and not self._demo_high_growth.pyramiding_enabled:
                    continue
                if len(matching) >= MAX_PYRAMID_LEGS:
                    continue
                if regime_name not in (REGIME_STRONG_TREND, REGIME_TREND_IGNITION):
                    continue
                t_sz = _tick_size(sym)
                entry_ref = ask if side is Side.BUY else bid
                sl_px = (
                    (bid - params["sl_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                    if side is Side.BUY
                    else (ask + params["sl_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                )
                cand_qty = self._compute_quantity(
                    symbol=sym,
                    side=side,
                    bid=bid,
                    ask=ask,
                    sl_price=sl_px,
                    total_equity=deployable_eq,
                    risk_multiplier=risk_mult if risk_mult > Decimal("0") else Decimal("0.50"),
                    quotes_map=quotes_map,
                )
                _, q_ccy = self._router.barbell._calc.split_symbol(sym)
                conv = self._router.barbell._calc.conversion_rate(q_ccy, quotes_map) if quotes_map else Decimal("1")
                mt5_venues = [
                    self._router.venues.get(b)
                    for b in self._router.priority_order
                    if isinstance(self._router.venues.get(b), Mt5PaperBrokerVenue)
                ]
                online_mt5_v = next(
                    (v for v in mt5_venues if v.account is not None and not getattr(v, "is_offline", False)),
                    mt5_venues[0] if mt5_venues else None,
                )
                if online_mt5_v is not None:
                    pyr_csize = online_mt5_v.margin_calculator.contract_size_for(sym)
                elif sym == "XAUUSD":
                    pyr_csize = MT5_GOLD_CONTRACT_SIZE
                else:
                    pyr_csize = MT5_INDEX_CONTRACT_SIZE if sym in INDEX_INSTRUMENTS else MT5_CONTRACT_SIZE
                legs = [
                    PyramidLegSnapshot(
                        ticket=str(m["ticket"]),
                        symbol=sym,
                        side=side,
                        units=Decimal(str(m.get("volume_lots", "1"))) * pyr_csize,
                        entry_price=Decimal(str(m["entry_price"])),
                        stop_loss=Decimal(str(m["stop_loss"])) if m.get("stop_loss") else None,
                        protection_stage=str(m.get("protection_stage", "INITIAL_SL")),
                    )
                    for m in matching
                ]
                pyr = evaluate_house_money_pyramid_leg(
                    symbol=sym,
                    side=side,
                    regime=regime_name,
                    existing_legs=legs,
                    new_leg_entry=entry_ref,
                    new_leg_stop=sl_px,
                    new_leg_units=cand_qty,
                    quote_to_usd=conv,
                )
                if not pyr.allowed:
                    continue
                self._last_evaluated_symbol = sym
                self._last_evaluated_regime = regime_name
                self._top_watch_symbol = best_sym or sym
                return (
                    sym,
                    side,
                    bid,
                    ask,
                    f"{setup_note} [{pyr.reason}]",
                    regime_name,
                    True,
                    str(matching[0]["ticket"]),
                    len(matching) + 1,
                )

            if not allow_cold_open:
                continue
            if self._demo_high_growth.enabled and now is not None:
                if self._demo_high_growth.post_loss_cooldown_seconds > 0:
                    cd_until = self._symbol_loss_cooldown_until.get(sym)
                    if cd_until is not None and now < cd_until:
                        rem_s = max(1, int((cd_until - now).total_seconds()))
                        dial_cap_block = (
                            f"DEMO_POST_LOSS_COOLDOWN ({sym}: {rem_s}s remaining after closed loss)"
                        )
                        continue
                if (
                    self._demo_high_growth.block_us_close_chop
                    and sym in ("NAS100", "US30", "SPX500")
                    and _is_us_equity_pre_close_chop(now)
                ):
                    dial_cap_block = (
                        f"DEMO_US_CLOSE_CHOP_GUARD ({sym}: 20:30-21:00 UTC pre-close chop filter)"
                    )
                    continue
            t_sz_sym = _tick_size(sym)
            eff_sl_collar = params["sl_distance"]
            candles_m1 = info.get("candles_m1")
            live_atr_m1 = _compute_live_candle_atr(candles_m1)
            entry_px_est = ask if side is Side.BUY else bid
            if self._demo_high_growth.enabled and self._demo_high_growth.let_winners_run:
                if live_atr_m1 is not None and live_atr_m1 > Decimal("0"):
                    atr_sl_est = min(live_atr_m1 * Decimal("2.50"), entry_px_est * Decimal("0.0100")).quantize(
                        t_sz_sym, rounding=ROUND_HALF_UP
                    )
                    if atr_sl_est > eff_sl_collar:
                        eff_sl_collar = atr_sl_est
            apply_ema21_stretch_collar = len(mids) >= 21 and (
                regime_name == REGIME_TREND_IGNITION or self._demo_high_growth.enabled
            )
            if apply_ema21_stretch_collar:
                max_ema21_stretch = eff_sl_collar * Decimal("0.60")
                if side is Side.BUY:
                    ema_stretch = ask - regime_res.ema_21
                    if ema_stretch > max_ema21_stretch:
                        dial_cap_block = (
                            f"ANTI_CHASE_STRETCH_BLOCKED ({sym} BUY stretched {decimal_text(ema_stretch)} "
                            f"> {decimal_text(max_ema21_stretch)} above EMA21)"
                        )
                        continue
                else:
                    ema_stretch = regime_res.ema_21 - bid
                    if ema_stretch > max_ema21_stretch:
                        dial_cap_block = (
                            f"ANTI_CHASE_STRETCH_BLOCKED ({sym} SELL stretched {decimal_text(ema_stretch)} "
                            f"> {decimal_text(max_ema21_stretch)} below EMA21)"
                        )
                        continue
            if live_atr_m1 is not None and live_atr_m1 > Decimal("0"):
                last_hl = _latest_candle_high_low(candles_m1)
                if last_hl is not None:
                    c_hi, c_lo = last_hl
                    c_range = c_hi - c_lo
                    if c_range > live_atr_m1 * Decimal("2.00"):
                        if side is Side.BUY and ask >= c_hi - (c_range * Decimal("0.10")):
                            dial_cap_block = (
                                f"ANTI_CHASE_IMPULSE_EXTREME_BLOCKED ({sym} BUY at top 10% of >2.0x ATR M1 impulse bar)"
                            )
                            continue
                        if side is Side.SELL and bid <= c_lo + (c_range * Decimal("0.10")):
                            dial_cap_block = (
                                f"ANTI_CHASE_IMPULSE_EXTREME_BLOCKED ({sym} SELL at bottom 10% of >2.0x ATR M1 impulse bar)"
                            )
                            continue
            corr_ok, corr_reason = evaluate_correlation_cap(
                candidate_symbol=sym,
                candidate_side=side,
                open_positions=open_meta_list,
                price_history=corr_hist,
                is_pyramid_add=False,
            )
            if not corr_ok:
                if CORRELATED_OFFSET_BLOCKED_CODE in corr_reason:
                    dial_cap_block = corr_reason
                continue
            if fast_tick and sym not in INDEX_INSTRUMENTS and abs(mids[-1] - mids[-min(len(mids), 5)]) < spread * Decimal("4"):
                continue
            self._last_evaluated_symbol = sym
            self._last_evaluated_regime = regime_name
            self._top_watch_symbol = best_sym or sym
            return sym, side, bid, ask, setup_note, regime_name, False, None, 1
        if best_sym is not None:
            self._top_watch_symbol = best_sym
            self._last_evaluated_symbol = best_sym
            self._last_evaluated_regime = best_reg
            if best_reg in (
                REGIME_TREND_IGNITION,
                REGIME_STRONG_TREND,
                REGIME_CHOP_RANGE,
                REGIME_SPREAD_SPIKE,
            ):
                self._last_regime = str(best_reg)
        self._last_dial_skip_reason = dial_cap_block
        return None

    def _read_vault_snapshot_outside_lock(self) -> Mapping[str, Any]:
        if self._profit_vault is None:
            return {}
        try:
            v_data = self._profit_vault.snapshot()
            with self._lock:
                raw_ic = v_data.get("initial_capital_usd")
                self._cached_vault_init_cap = (
                    Decimal(str(raw_ic)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                    if raw_ic not in (None, "")
                    else None
                )
                self._cached_settled_disbursed_usd = Decimal(
                    str(v_data.get("confirmed_settled_disbursed_usd", "0") or "0")
                ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            return v_data
        except Exception as exc_vs:
            logger.debug("profit vault snapshot skipped: %s", type(exc_vs).__name__)
            return {}

    def _resolve_initial_capital_usd(
        self,
        v_snap: Mapping[str, Any] | None = None,
        *,
        allow_vault_io: bool = True,
        equities: Mapping[str, Decimal] | None = None,
        offline_brokers: Sequence[str] | None = None,
    ) -> Decimal | None:
        if self._profit_vault is not None:
            if v_snap is not None and v_snap.get("initial_capital_usd") not in (None, ""):
                return Decimal(str(v_snap["initial_capital_usd"])).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
            if self._cached_vault_init_cap is not None:
                return self._cached_vault_init_cap
            if allow_vault_io and v_snap is None and hasattr(self._profit_vault, "configured_initial_capital_usd"):
                try:
                    v_cfg = self._profit_vault.configured_initial_capital_usd()
                    if v_cfg is not None:
                        self._cached_vault_init_cap = v_cfg
                        return v_cfg
                except Exception as exc_vcfg:
                    logger.debug("vault initial capital lookup skipped: %s", type(exc_vcfg).__name__)
        if self._explicit_initial_capital_usd is not None:
            return self._explicit_initial_capital_usd
        raw_env_cap = str(self._router._env.get(ENV_INITIAL_CAPITAL_USD, "")).strip()
        if raw_env_cap:
            try:
                parsed_cap = Decimal(raw_env_cap)
                if parsed_cap.is_finite() and parsed_cap > Decimal("0"):
                    return parsed_cap.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            except (ValueError, ArithmeticError):
                pass
        if self._router.execution_mode == "DEMO":
            configured_brokers = [
                b_id
                for b_id in self._router.priority_order
                if self._router.is_configured(b_id) or b_id in self._router.venues
            ]
            status_map = getattr(self._router, "_status", {}) or {}
            off_set: set[str] = set(offline_brokers or ())
            for b_id, st in status_map.items():
                if st in ("BROKER_OFFLINE", "FAILED", "NOT_CONFIGURED", "SNAPSHOT_UNVERIFIED"):
                    off_set.add(b_id)
            if offline_brokers is None and callable(getattr(self._router, "is_broker_offline", None)):
                for b_id in configured_brokers:
                    if self._router.is_broker_offline(b_id):
                        off_set.add(b_id)
            eq_map: Mapping[str, Decimal] = equities or getattr(self._router, "_last_equity", {}) or {}
            attestations = getattr(self._router, "_attestations", {}) or {}
            if (
                BROKER_HUGOSWAY_MT5 in configured_brokers
                and BROKER_HUGOSWAY_MT5 in eq_map
                and eq_map.get(BROKER_HUGOSWAY_MT5, Decimal("0")) <= Decimal("0")
                and BROKER_HUGOSWAY_MT5 not in attestations
            ):
                off_set.add(BROKER_HUGOSWAY_MT5)
            excluded: list[str] = []
            if BROKER_HUGOSWAY_MT5 not in configured_brokers or BROKER_HUGOSWAY_MT5 in off_set:
                active_demo = [
                    b_id
                    for b_id in configured_brokers
                    if b_id != BROKER_HUGOSWAY_MT5 and b_id not in off_set
                ]
                if BROKER_HUGOSWAY_MT5 in configured_brokers and BROKER_HUGOSWAY_MT5 in off_set:
                    excluded.append(BROKER_HUGOSWAY_MT5)
                if active_demo:
                    online_eq_sum = sum(
                        (Decimal(eq_map.get(b_id, Decimal("0"))) for b_id in active_demo),
                        Decimal("0.00"),
                    )
                    if (
                        excluded
                        or (
                            len(active_demo) == 2
                            and (not eq_map or online_eq_sum >= Decimal("25000.00"))
                        )
                    ):
                        self._excluded_offline_demo_brokers = tuple(excluded)
                        return (
                            DEFAULT_DEMO_PER_BROKER_CAPITAL_USD * Decimal(len(active_demo))
                        ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            self._excluded_offline_demo_brokers = tuple(excluded)
            if len(configured_brokers) == 3 and BROKER_HUGOSWAY_MT5 not in off_set:
                return DEFAULT_DEMO_3BROKER_CAPITAL_USD
        if self._router.execution_mode == "LIVE":
            if self._router._initial_peak_equity is not None and self._router._initial_peak_equity > Decimal("0"):
                return self._router._initial_peak_equity.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            bal_sum = Decimal("0.00")
            for venue in self._router.venues.values():
                if isinstance(venue, Mt5PaperBrokerVenue) and venue.account is not None:
                    bal_sum += venue.account.balance
                elif isinstance(venue, OandaPracticeFallbackVenue) and venue.nav is not None:
                    bal_sum += venue.nav
            if bal_sum > Decimal("0.00"):
                return bal_sum.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        return None

    def _principal_surplus_metrics(
        self,
        total_eq: Decimal,
        *,
        v_snap: Mapping[str, Any] | None = None,
        equities: Mapping[str, Decimal] | None = None,
        offline_brokers: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        v_data: Mapping[str, Any] = v_snap if v_snap is not None else {}
        settled_disbursed_usd = (
            Decimal(str(v_data.get("confirmed_settled_disbursed_usd", "0") or "0")).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            if v_snap is not None
            else self._cached_settled_disbursed_usd
        )
        offline_ids = (
            list(offline_brokers)
            if offline_brokers is not None
            else (
                list(self._router.offline_brokers())
                if callable(getattr(self._router, "offline_brokers", None))
                else []
            )
        )
        eq_lookup: Mapping[str, Decimal] = (
            equities
            if equities is not None
            else (self._router.equities() if offline_ids else {})
        )
        eff_init_cap = self._resolve_initial_capital_usd(
            v_data,
            allow_vault_io=False,
            equities=eq_lookup,
            offline_brokers=offline_ids,
        )
        excluded_offline = set(self._excluded_offline_demo_brokers)
        cold_unknown = tuple(
            sorted(
                b
                for b in offline_ids
                if b not in excluded_offline and eq_lookup.get(b, Decimal("0")) <= Decimal("0")
            )
        )
        if not cold_unknown and self._cold_offline_baseline_eq:
            self._cold_offline_baseline_eq.clear()
        eq_q = total_eq.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        economic_eq = (eq_q + settled_disbursed_usd).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if eff_init_cap is not None:
            principal_usd = eff_init_cap
            if cold_unknown and economic_eq < principal_usd:
                baseline_online = self._cold_offline_baseline_eq.setdefault(cold_unknown, economic_eq)
                online_delta = (economic_eq - baseline_online).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                net_surplus = online_delta
                with localcontext() as ctx:
                    ctx.prec = 28
                    net_surplus_pct = (
                        ((net_surplus / principal_usd) * Decimal("100")).quantize(
                            Decimal("0.01"), rounding=ROUND_HALF_UP
                        )
                        if principal_usd > Decimal("0")
                        else Decimal("0.00")
                    )
                if online_delta < Decimal("0.00"):
                    capital_status = CAPITAL_STATUS_RECOVERY_MODE
                    deficit_usd = (-online_delta).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                else:
                    capital_status = CAPITAL_STATUS_AT_PRINCIPAL
                    deficit_usd = Decimal("0.00")
            else:
                net_surplus = (economic_eq - principal_usd).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                with localcontext() as ctx:
                    ctx.prec = 28
                    net_surplus_pct = (
                        ((net_surplus / principal_usd) * Decimal("100")).quantize(
                            Decimal("0.01"), rounding=ROUND_HALF_UP
                        )
                        if principal_usd > Decimal("0")
                        else Decimal("0.00")
                    )
                if net_surplus < Decimal("0.00"):
                    capital_status = CAPITAL_STATUS_RECOVERY_MODE
                    deficit_usd = (-net_surplus).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                elif net_surplus > Decimal("0.00"):
                    capital_status = CAPITAL_STATUS_IN_SURPLUS
                    deficit_usd = Decimal("0.00")
                else:
                    capital_status = CAPITAL_STATUS_AT_PRINCIPAL
                    deficit_usd = Decimal("0.00")
        else:
            fallback_base = self._router._initial_peak_equity if self._router._initial_peak_equity else eq_q
            principal_usd = Decimal(fallback_base).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            net_surplus = (economic_eq - principal_usd).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            with localcontext() as ctx:
                ctx.prec = 28
                net_surplus_pct = (
                    ((net_surplus / principal_usd) * Decimal("100")).quantize(
                        Decimal("0.01"), rounding=ROUND_HALF_UP
                    )
                    if principal_usd > Decimal("0")
                    else Decimal("0.00")
                )
            capital_status = (
                CAPITAL_STATUS_IN_SURPLUS if net_surplus > Decimal("0.00") else CAPITAL_STATUS_AT_PRINCIPAL
            )
            deficit_usd = Decimal("0.00")
        return {
            "configured_initial_capital_usd": eff_init_cap,
            "principal_usd": principal_usd,
            "current_total_equity_usd": eq_q,
            "economic_equity_usd": economic_eq,
            "net_surplus_usd": net_surplus,
            "net_surplus_pct": net_surplus_pct,
            "deficit_to_principal_usd": deficit_usd,
            "capital_status": capital_status,
            "in_recovery_mode": capital_status == CAPITAL_STATUS_RECOVERY_MODE,
            "vault_sweeps_paused_for_recovery": capital_status != CAPITAL_STATUS_IN_SURPLUS,
            "cold_offline_unknown": bool(cold_unknown),
        }

    def sync_session_profit_to_vault(self, *, now: datetime | None = None) -> dict[str, Any] | None:
        """Explicit write-path reconciliation of current session realized net P&L into ProfitSweepVault (never holds self._lock across vault I/O)."""
        if self._profit_vault is None or not hasattr(self._profit_vault, "reconcile_session_realized_profit"):
            with self._lock:
                self._startup_vault_synced = True
            return None
        ts = self._now(now)
        v_snap = self._read_vault_snapshot_outside_lock()
        with self._lock:
            equities = self._router.equities()
            total_eq = self._router.barbell.total_equity(equities)
            ps = self._principal_surplus_metrics(total_eq, v_snap=v_snap, equities=equities)
            dq_snap = self._quota.snapshot(
                now=ts,
                starting_equity=total_eq if total_eq > Decimal("0") else None,
                in_recovery_mode=bool(ps["in_recovery_mode"]),
            )
            sdate = str(dq_snap.get("session_date", "")).strip()
            sess_net = Decimal(str(dq_snap.get("realized_net_pnl_usd", "0")))
            init_cap_arg = ps["configured_initial_capital_usd"]
            econ_eq_sync = ps["economic_equity_usd"]
        if not sdate:
            return None
        if init_cap_arg is None:
            init_cap_arg = self._compounding_starting_principal_ro()
        self._sync_vault_sweep_ratio_for_write(econ_eq_sync)
        res = self._profit_vault.reconcile_session_realized_profit(
            session_date=sdate,
            session_realized_net_usd=sess_net,
            occurred_at=ts,
            total_equity_usd=total_eq,
            initial_capital_usd=init_cap_arg,
        )
        if isinstance(res, Mapping):
            with self._lock:
                raw_ic = res.get("initial_capital_usd")
                self._cached_vault_init_cap = (
                    Decimal(str(raw_ic)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                    if raw_ic not in (None, "")
                    else None
                )
                self._cached_settled_disbursed_usd = Decimal(
                    str(res.get("confirmed_settled_disbursed_usd", "0") or "0")
                ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        with self._lock:
            self._startup_vault_synced = True
            self._startup_vault_next_retry_at = None
            self._last_vault_sync_error = None
        return res

    def _attempt_startup_vault_sync_post_protection(self, ts: datetime) -> None:
        """Fault-isolated startup vault sync executed OUTSIDE self._lock ONLY AFTER open-position stop protection."""
        if self._profit_vault is None or not hasattr(self._profit_vault, "reconcile_session_realized_profit"):
            with self._lock:
                self._startup_vault_synced = True
            return
        with self._lock:
            if self._startup_vault_synced:
                return
            if self._startup_vault_next_retry_at is not None and ts < self._startup_vault_next_retry_at:
                return
        try:
            self.sync_session_profit_to_vault(now=ts)
        except Exception as exc_sync:
            retry_at = ts + timedelta(seconds=self._startup_vault_retry_cooldown_seconds)
            with self._lock:
                self._startup_vault_synced = False
                self._startup_vault_next_retry_at = retry_at
                self._last_vault_sync_error = type(exc_sync).__name__
            logger.warning(
                "post-protection startup vault sync deferred (%s); next retry at %s",
                type(exc_sync).__name__,
                _iso(retry_at),
            )

    def record_closed_pnl(
        self,
        pnl_usd: Decimal,
        *,
        symbol: str,
        ticket: str,
        broker_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = self._now(now)
        v_snap = self._read_vault_snapshot_outside_lock()
        with self._lock:
            equities = self._router.equities()
            total_eq = self._router.barbell.total_equity(equities)
            popped_meta = self._open_position_meta.pop(ticket, None)
            active_brk = getattr(self._router, "active_broker_id", None)
            eff_broker = (
                str(broker_id).strip()
                if (broker_id is not None and str(broker_id).strip())
                else (
                    str(popped_meta.get("broker_id")).strip()
                    if (isinstance(popped_meta, Mapping) and popped_meta.get("broker_id"))
                    else (str(active_brk).strip() if active_brk else "DUAL_SHIELD")
                )
            )
            ps = self._principal_surplus_metrics(total_eq, v_snap=v_snap)
            snap = self._quota.record_realized_trade(
                pnl_usd,
                symbol=symbol,
                ticket=ticket,
                trade_id=ticket,
                broker_id=eff_broker,
                starting_equity=total_eq,
                now=ts,
                in_recovery_mode=bool(ps["in_recovery_mode"]),
            )
            if snap["status"] in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED):
                self._current_focus_status = (
                    f"RESEARCH_RESPITE: Profits Banked ({snap['realized_net_pnl_usd']} USD · "
                    f"Floor {snap['protected_profit_floor_usd']} USD) · "
                    f"Observing {self._top_watch_symbol or '20 MARKETS'}"
                )
            if not snap["new_risk_allowed"]:
                self._governance_reason = str(snap["lock_reason"] or snap["status"])
            init_cap_arg = ps["configured_initial_capital_usd"]
            econ_eq_closed = ps["economic_equity_usd"]
            has_live_eq_closed = self._has_connected_broker_equity_unlocked() or total_eq > Decimal("0")
        if self._phase8_bridge is not None:
            try:
                raw_side_rc = (
                    str(popped_meta.get("side") or "BUY").strip().upper()
                    if isinstance(popped_meta, Mapping)
                    else "BUY"
                )
                side_rc = Side.SELL if raw_side_rc == Side.SELL.value else Side.BUY
                raw_lots_rc = popped_meta.get("volume_lots", "0.01") if isinstance(popped_meta, Mapping) else "0.01"
                raw_px_rc = popped_meta.get("entry_price", "1.00") if isinstance(popped_meta, Mapping) else "1.00"
                self._phase8_bridge.record_broker_fill_or_close(
                    broker_id=self._resolve_phase8_broker_id(eff_broker),
                    symbol=symbol,
                    event_type=ExecutionEventType.CLOSE_MANUAL,
                    event_id=f"rcpnl-{ticket}-{int(ts.timestamp() * 1000)}",
                    order_id=f"ord-{ticket}",
                    position_ticket=str(ticket),
                    side=side_rc,
                    quantity_lots=max(Decimal("0.01"), Decimal(str(raw_lots_rc))),
                    price=max(Decimal("0.00"), Decimal(str(raw_px_rc))),
                    realized_pnl_usd=pnl_usd,
                    current_equity_usd=econ_eq_closed if has_live_eq_closed else None,
                    now_utc=ts,
                )
            except Exception as exc_p8rc:
                logger.warning("record_closed_pnl phase8 publish skipped for %s: %s", ticket, type(exc_p8rc).__name__)
        if self._profit_vault is not None:
            try:
                if init_cap_arg is None:
                    init_cap_arg = self._compounding_starting_principal_ro()
                self._sync_vault_sweep_ratio_for_write(econ_eq_closed)
                self._profit_vault.record_realized_close(
                    trade_id=ticket,
                    symbol=symbol,
                    broker_id=eff_broker,
                    realized_net_usd=pnl_usd,
                    occurred_at=ts,
                    session_date=str(snap.get("session_date", "")),
                    total_equity_usd=total_eq,
                    initial_capital_usd=init_cap_arg,
                )
                self.sync_session_profit_to_vault(now=ts)
            except Exception as exc_vsync:
                with self._lock:
                    self._last_vault_sync_error = type(exc_vsync).__name__
                logger.warning("record_closed_pnl vault sync deferred for %s: %s", ticket, type(exc_vsync).__name__)
        if self._adaptive_lab is not None:
            try:
                raw_s_rc = (
                    str(popped_meta.get("side") or "BUY").strip().upper()
                    if isinstance(popped_meta, Mapping)
                    else "BUY"
                )
                side_rc_lab = Side.SELL if raw_s_rc == Side.SELL.value else Side.BUY
                eff_cap_lab = init_cap_arg if (init_cap_arg is not None and init_cap_arg > Decimal("0")) else Decimal("200000.00")
                sw_r_lab = Decimal("0.00") if self._demo_high_growth.enabled else Decimal("0.50")
                self._adaptive_lab.record_trade_close(
                    source_channel="LIVE_DEMO",
                    trade_id=str(ticket),
                    symbol=symbol,
                    side=side_rc_lab,
                    net_pnl_usd=pnl_usd,
                    current_equity_usd=total_eq if total_eq > Decimal("0") else eff_cap_lab,
                    starting_principal_usd=eff_cap_lab,
                    vault_sweep_ratio=sw_r_lab,
                    now=ts,
                )
            except Exception as exc_rc_lab:
                logger.warning("record_closed_pnl adaptive lab attribution skipped for %s: %s", ticket, type(exc_rc_lab).__name__)
        return snap

    def _record_ai_cooldown_unlocked(self, key: tuple[str, str, bool], ts: datetime, reason: str) -> None:
        """Record a bounded per-(symbol, side, pyramid) AI inference cooldown."""
        if self._ai_inference_cooldown_seconds <= 0.0:
            return
        expired = [k for k, exp in self._ai_cooldown_until.items() if exp <= ts]
        for k in expired:
            self._ai_cooldown_until.pop(k, None)
            self._ai_cooldown_reason.pop(k, None)
        while len(self._ai_cooldown_until) >= MAX_AI_COOLDOWN_ENTRIES:
            oldest_k = next(iter(self._ai_cooldown_until))
            self._ai_cooldown_until.pop(oldest_k, None)
            self._ai_cooldown_reason.pop(oldest_k, None)
        self._ai_cooldown_until[key] = ts + timedelta(seconds=self._ai_inference_cooldown_seconds)
        self._ai_cooldown_reason[key] = str(reason)[:80]

    def _build_wait_cycle_unlocked(
        self,
        *,
        cycle_id: str,
        ts: datetime,
        t0_ns: int,
        active_id: str,
        sym: str | None,
        reason: str,
        prot_updates: list[dict[str, Any]],
        quotes_map: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        eff_depth: str | None = None,
        regime_name: str | None = None,
    ) -> dict[str, Any]:
        """Record and return a clean non-inference WAIT cycle report under ``self._lock``."""
        self._last_action = "WAIT"
        self._last_symbol = sym
        self._last_reason = reason
        self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
        if self._parallel_tiers is not None and quotes_map:
            self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
        if self._adaptive_lab is not None and not fast_tick and quotes_map:
            try:
                synth_mkts = {k_s: {"bid": decimal_text(v_s[0]), "ask": decimal_text(v_s[1])} for k_s, v_s in quotes_map.items()}
                self._adaptive_lab.process_shadow_tick(
                    markets=synth_mkts,
                    tick_history=self._tick_history,
                    regime_classifier=lambda m_seq, sp_v, sl_v: self._trend_detector.classify(
                        mids=m_seq, spread=sp_v, normal_sl_distance=sl_v
                    ),
                    default_sl_lookup=lambda s_id: self._protection_cfg(s_id, Decimal("1.00"))["sl_distance"],
                    now=ts,
                )
            except Exception as exc_shd_w:
                logger.debug("shadow incubator tick skipped on WAIT: %s", type(exc_shd_w).__name__)
        report: dict[str, Any] = {
            "schema": "cas-forex.ai-cycle/1",
            "cycle_id": cycle_id,
            "observed_at": _iso(ts),
            "model_id": active_id,
            "cadence": self._last_cadence,
        }
        if eff_depth is not None:
            report["thinking_depth"] = eff_depth
        if regime_name is not None:
            report["regime"] = regime_name
        report.update({
            "action": "WAIT",
            "symbol": sym,
            "reason": reason,
            "valve_score": self._last_valve_score,
            "protection_updates": prot_updates,
        })
        self._append_journal_cycle(report)
        return report

    def _handle_daily_call_cap_paused(
        self,
        op_exc: OperatorUnavailable,
        *,
        utc_day: str,
        cycle_id: str,
        ts: datetime,
        t0_ns: int,
        active_id: str,
        sym: str,
        eff_depth: str,
        regime_name: str,
        prot_updates: list[dict[str, Any]],
        quotes_map: Mapping[str, tuple[Decimal, Decimal]],
    ) -> dict[str, Any] | None:
        """Pause AI inference cleanly for the current UTC day when daily call budget is exhausted."""
        if self._ai_inference_cooldown_seconds <= 0.0 or "MODEL_DAILY_CALL_CAP_EXCEEDED" not in str(op_exc):
            return None
        with self._lock:
            self._ai_daily_cap_blocked_day = utc_day
            return self._build_wait_cycle_unlocked(
                cycle_id=cycle_id,
                ts=ts,
                t0_ns=t0_ns,
                active_id=active_id,
                sym=sym,
                reason=f"AI_DAILY_CALL_CAP_PAUSED ({utc_day}): 50ms stop-loss protection active; resets 00:00 UTC",
                prot_updates=prot_updates,
                quotes_map=quotes_map,
                eff_depth=eff_depth,
                regime_name=regime_name,
            )

    def _observe_markets_readonly(
        self,
        markets: Mapping[str, Mapping[str, Any]],
    ) -> tuple[str | None, str | None]:
        ordered_syms = list(INDEX_INSTRUMENTS) + [s for s in markets if s not in INDEX_INSTRUMENTS]
        best_ratio = Decimal("-1")
        best_sym: str | None = None
        best_reg: str | None = None
        for sym in ordered_syms:
            info = markets.get(sym)
            if not info:
                continue
            try:
                bid = Decimal(str(info["bid"]))
                ask = Decimal(str(info["ask"]))
            except (KeyError, ValueError, TypeError, ArithmeticError):
                continue
            if ask <= bid:
                continue
            spread = ask - bid
            hist = list(self._tick_history.get(sym, ()))
            if len(hist) < 3:
                if best_sym is None:
                    best_sym = sym
                    best_reg = "OBSERVING"
                continue
            params = self._protection_cfg(sym, Decimal("0.50"))
            mids = [(b + a) / Decimal("2") for b, a in hist[-50:]]
            reg_res = self._trend_detector.classify(
                mids=mids,
                spread=spread,
                normal_sl_distance=params["sl_distance"],
            )
            move_ratio = abs(mids[-1] - mids[0]) / max(spread, Decimal("0.000000001"))
            if move_ratio > best_ratio:
                best_ratio = move_ratio
                best_sym = sym
                best_reg = reg_res.regime
        if best_sym is not None:
            self._top_watch_symbol = best_sym
            self._last_evaluated_symbol = best_sym
            if best_reg is not None:
                self._last_evaluated_regime = best_reg
        return best_sym, best_reg

    def run_fast_tick_cycle(
        self,
        *,
        mt5_quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        feed_source: str = FEED_MT5_FAST_SPOOL,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """50ms direct-MT5-spool fast burst cycle (blocks slow 15s public-fallback micro-scalps)."""
        if feed_source != FEED_MT5_FAST_SPOOL:
            with self._lock:
                self._veto_count += 1
                self._last_action = "VETOED"
                self._last_reason = f"SLOW_PUBLIC_FEED_SCALP_BLOCKED ({feed_source})"
            return {
                "schema": "cas-forex.ai-cycle/1",
                "cycle_id": f"cycle-{self._cycle_seq}",
                "observed_at": _iso(self._now(now)),
                "model_id": self._registry.active_model_id,
                "cadence": "FAST_TICK_BLOCKED",
                "action": "VETOED",
                "symbol": None,
                "reason": self._last_reason,
                "valve_score": self._last_valve_score,
                "protection_updates": [],
            }
        return self.run_cycle(None, mt5_quotes=mt5_quotes, fast_tick=True, now=now)

    def run_once(
        self,
        stream_envelope: Mapping[str, Any] | None = None,
        *,
        index_stream: Mapping[str, Any] | None = None,
        mt5_quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        fast_tick: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Alias for ``run_cycle`` executing one protection-first deterministic + AI cycle."""
        return self.run_cycle(
            stream_envelope,
            index_stream=index_stream,
            mt5_quotes=mt5_quotes,
            fast_tick=fast_tick,
            now=now,
        )

    def run_cycle(
        self,
        stream_envelope: Mapping[str, Any] | None = None,
        *,
        index_stream: Mapping[str, Any] | None = None,
        mt5_quotes: Mapping[str, tuple[Decimal, Decimal]] | None = None,
        fast_tick: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Run one deterministic + AI decision cycle with non-blocking 50ms stop protection & 2-speed brain."""
        t0_ns = time.monotonic_ns()
        ts = self._now(now)

        # Phase 1a: Open-position stop protection ALWAYS executes FIRST with zero vault I/O!
        fast_bundle: dict[str, Any] = {}
        prot_updates = self.evaluate_fast_protection(
            quotes=mt5_quotes, now=ts, _out_equity_bundle=fast_bundle
        )
        # Phase 1b (OUTSIDE self._lock): throttled 60s OANDA self-heal, startup vault sync, vault & dial reads
        if not fast_tick and callable(getattr(self._router, "try_reconnect_oanda", None)):
            try:
                self._router.try_reconnect_oanda(now=ts)
            except (LiveBrokerEndpointForbiddenError, LiveAuthorizationError):
                raise
            except Exception as exc_oa:
                logger.warning("background OANDA reconnect skipped: %s", type(exc_oa).__name__)
        self._attempt_startup_vault_sync_post_protection(ts)
        v_snap_cyc = self._read_vault_snapshot_outside_lock()
        raw_dial_cyc = self._read_dial_snapshot_outside_lock()
        pending_disb_cyc = Decimal(str(v_snap_cyc.get("pending_disbursement_usd", "0") or "0"))

        with self._lock:
            self._cycle_seq += 1
            cycle_id = f"cycle-{self._cycle_seq}"
            self._last_cadence = f"{self._fast_tick_ms}ms_FAST_TICK" if fast_tick else f"STANDARD_{len(EXPANDED_MARKETS)}_MARKETS"
            markets = self._collect_market_quotes(stream_envelope, index_stream, mt5_quotes)
            quotes_map = {
                s: (Decimal(str(m["bid"])), Decimal(str(m["ask"])))
                for s, m in markets.items()
                if "bid" in m and "ask" in m
            }
            eq_bundle_cyc = (
                fast_bundle if (fast_bundle and not prot_updates) else self._router_equity_bundle_unlocked()
            )
            equities = eq_bundle_cyc["equities"]
            total_eq = eq_bundle_cyc["total_eq"]
            online_total_eq_cyc = eq_bundle_cyc["online_total_eq"]
            eff_dd_eq_cyc = eq_bundle_cyc["eff_dd_eq"]
            peak_eq = eq_bundle_cyc["eff_dd_peak"]
            if (
                self._demo_auto_replenish_enabled
                and self._router.execution_mode == "DEMO"
                and not bool(getattr(self._router, "_live_armed", False))
            ):
                reanchored_cyc = self._maybe_reanchor_demo_baseline_unlocked(
                    online_eq=online_total_eq_cyc,
                    eff_eq=eff_dd_eq_cyc,
                    eff_peak=peak_eq,
                    eff_scope=str(eq_bundle_cyc.get("eff_dd_scope") or ""),
                    now=ts,
                )
                if reanchored_cyc is not None:
                    eq_bundle_cyc = self._router_equity_bundle_unlocked()
                    equities = eq_bundle_cyc["equities"]
                    total_eq = eq_bundle_cyc["total_eq"]
                    online_total_eq_cyc = eq_bundle_cyc["online_total_eq"]
                    eff_dd_eq_cyc = eq_bundle_cyc["eff_dd_eq"]
                    peak_eq = eq_bundle_cyc["eff_dd_peak"]
            ps_cyc = self._principal_surplus_metrics(
                total_eq,
                v_snap=v_snap_cyc,
                equities=equities,
                offline_brokers=eq_bundle_cyc["offline_brokers"],
            )
            in_rec_cyc = bool(ps_cyc["in_recovery_mode"])
            deployable_eq = (
                max(Decimal("0"), online_total_eq_cyc - pending_disb_cyc)
                if self._profit_vault is not None
                else online_total_eq_cyc
            )
            self._quota.observe_day_start(total_eq, now=ts, in_recovery_mode=in_rec_cyc)

            allowed, quota_veto, risk_mult = self._quota.evaluate_new_risk(
                ActionKind.OPEN, now=ts, starting_equity=total_eq, in_recovery_mode=in_rec_cyc
            )
            q_snap = self._quota.snapshot(
                now=ts,
                starting_equity=total_eq if total_eq > 0 else None,
                in_recovery_mode=in_rec_cyc,
            )
            quota_status = q_snap["status"]
            self._last_quota_status = str(quota_status)
            self._last_consec_losses = max(0, int(q_snap.get("consecutive_losses", 0) or 0))
            dhg_eq_base_cyc = total_eq if total_eq > Decimal("0") else (self._explicit_initial_capital_usd or REFERENCE_CAPITAL_USD)
            dhg_goal_usd_cyc = (dhg_eq_base_cyc * DEMO_HIGH_GROWTH_DAILY_GOAL_PCT).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            dhg_brake_usd_cyc = (dhg_eq_base_cyc * DEMO_HIGH_GROWTH_DAILY_LOSS_BRAKE_PCT).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            dhg_skip_respite = False
            if self._demo_high_growth.enabled:
                realized_pre_q = Decimal(str(q_snap.get("realized_net_pnl_usd", "0")))
                consec_pre_q = int(q_snap.get("consecutive_losses", 0) or 0)
                max_consec_pre_q = int(q_snap.get("max_consecutive_losses", 3) or 3)
                if consec_pre_q >= max_consec_pre_q or quota_status == QUOTA_STATUS_LOSS_TRIPPED:
                    allowed = False
                    if not quota_veto:
                        quota_veto = QUOTA_STATUS_LOSS_TRIPPED
                elif realized_pre_q <= -dhg_brake_usd_cyc:
                    allowed = False
                    quota_veto = f"DEMO_DAILY_LOSS_BRAKE (${decimal_text(realized_pre_q)} <= -${decimal_text(dhg_brake_usd_cyc)})"
                elif quota_status in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED) and realized_pre_q < dhg_goal_usd_cyc:
                    allowed = True
                    quota_veto = None
                    risk_mult = Decimal("1")
                    dhg_skip_respite = True
            if not dhg_skip_respite and quota_status in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED):
                obs_sym, obs_reg = self._observe_markets_readonly(markets)
                top_sym = obs_sym or self._top_watch_symbol
                respite_status = (
                    f"RESEARCH_RESPITE: Profits Banked ({q_snap['realized_net_pnl_usd']} USD · "
                    f"Floor {q_snap['protected_profit_floor_usd']} USD) · Observing {top_sym or '20 MARKETS'}"
                )
                self._current_focus_status = respite_status
                self._last_action = FOCUS_MODE_RESEARCH_RESPITE
                self._last_symbol = obs_sym
                self._last_reason = respite_status
                self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                respite_note = {
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "kind": FOCUS_MODE_RESEARCH_RESPITE,
                    "action": FOCUS_MODE_RESEARCH_RESPITE,
                    "symbol": obs_sym,
                    "regime": obs_reg,
                    "reason": respite_status[:200],
                    "detail": respite_status[:200],
                }
                self._recent_actions.appendleft(respite_note)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": self._registry.active_model_id,
                    "cadence": self._last_cadence,
                    "operating_mode": FOCUS_MODE_RESEARCH_RESPITE,
                    "respite_mode": True,
                    "action": FOCUS_MODE_RESEARCH_RESPITE,
                    "symbol": obs_sym,
                    "reason": respite_status,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            strong_runner_eligible = False

            pre_dial = self._resolve_master_dial_summary_unlocked(
                regime=self._last_regime,
                total_eq=online_total_eq_cyc if online_total_eq_cyc > Decimal("0") else total_eq,
                peak_eq=peak_eq,
                quota_snap=q_snap,
                raw_dial=raw_dial_cyc,
                dd_curr_eq=eff_dd_eq_cyc,
            )
            realized_today_pre = Decimal(str(q_snap.get("realized_net_pnl_usd", "0")))
            dial_pre_veto: str | None = None
            if pre_dial is not None and not self._demo_high_growth.enabled:
                pre_loss_brake = Decimal(str(pre_dial["daily_loss_brake_usd"]))
                pre_goal_usd = Decimal(str(pre_dial["session_goal_usd"]))
                if realized_today_pre <= -pre_loss_brake:
                    dial_pre_veto = (
                        f"DIAL_DAILY_LOSS_BRAKE (${decimal_text(realized_today_pre)} <= "
                        f"-${decimal_text(pre_loss_brake)})"
                    )
                elif realized_today_pre >= pre_goal_usd and not strong_runner_eligible:
                    dial_pre_veto = (
                        f"DIAL_SESSION_GOAL_REACHED (${decimal_text(realized_today_pre)} >= "
                        f"${decimal_text(pre_goal_usd)})"
                    )

            if self._governance_mode != GOVERNANCE_ACTIVE or not allowed or dial_pre_veto is not None:
                wait_reason = (
                    dial_pre_veto
                    if dial_pre_veto is not None
                    else (quota_veto if not allowed else f"Overseer governance is {self._governance_mode}")
                )
                if not allowed or dial_pre_veto is not None:
                    self._veto_count += 1
                self._last_action = "WAIT"
                self._last_symbol = None
                self._last_reason = str(wait_reason)
                self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": self._registry.active_model_id,
                    "cadence": self._last_cadence,
                    "action": "WAIT",
                    "symbol": None,
                    "reason": str(wait_reason),
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            macro_radar_scan = getattr(self, "_macro_radar", None)
            if macro_radar_scan is not None and not fast_tick:
                scan_snap = macro_radar_scan.snapshot(now=ts)
                if scan_snap.get("enabled") and scan_snap.get("fresh"):
                    scan_sym = str(self._top_watch_symbol or (EXPANDED_MARKETS[0] if EXPANDED_MARKETS else "EURUSD"))
                    macro_radar_scan.record_ai_usage(
                        usage_kind="MARKET_SCAN_WEATHER",
                        symbol=scan_sym,
                        detail=f"Checked {scan_snap['weather_level']} ({scan_snap['usd_bias']}) across {len(markets)} markets",
                        now=ts,
                    )
            setup = self._assess_setup_and_pyramid(
                markets,
                quotes_map=quotes_map,
                total_eq=eff_dd_eq_cyc,
                deployable_eq=deployable_eq,
                risk_mult=Decimal("0.50") if strong_runner_eligible else risk_mult,
                fast_tick=fast_tick,
                allow_cold_open=allowed,
                peak_eq=peak_eq,
                quota_snap=q_snap,
                raw_dial=raw_dial_cyc,
                now=ts,
            )
            if setup is None:
                if self._last_dial_skip_reason is not None:
                    self._veto_count += 1
                self._last_action = "WAIT"
                self._last_symbol = None
                self._last_reason = (
                    self._last_dial_skip_reason
                    if self._last_dial_skip_reason is not None
                    else (
                        str(quota_veto)
                        if strong_runner_eligible
                        else "No risk-compliant momentum or trend setup clears spread/regime gate."
                    )
                )
                self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": self._registry.active_model_id,
                    "cadence": self._last_cadence,
                    "action": "WAIT",
                    "symbol": None,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            sym, side, bid, ask, setup_note, regime_name, is_pyramid_add, parent_ticket, leg_index = setup
            macro_guard: dict[str, Any] | None = None
            macro_radar_cyc = getattr(self, "_macro_radar", None)
            if macro_radar_cyc is not None:
                macro_guard = macro_radar_cyc.observe_trade_proposal(
                    symbol=sym,
                    side=side.value,
                    now=ts,
                )
                if macro_guard.get("pause_new_entries"):
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = (
                        f"MACRO_RADAR_PAUSED_NEW_ENTRIES:{macro_guard.get('reason') or 'SEVERE_STORM'}"
                    )
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": self._registry.active_model_id,
                        "cadence": self._last_cadence,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report
            quota_full = self._quota.snapshot(
                now=ts,
                starting_equity=total_eq if total_eq > 0 else None,
                in_recovery_mode=in_rec_cyc,
            )
            gear_info = self._resolve_risk_gear(
                regime=regime_name, total_eq=eff_dd_eq_cyc, peak_eq=peak_eq, quota_snap=quota_full
            )
            dial_eff = self._resolve_master_dial_summary_unlocked(
                regime=regime_name,
                total_eq=online_total_eq_cyc if online_total_eq_cyc > Decimal("0") else total_eq,
                peak_eq=peak_eq,
                quota_snap=quota_full,
                raw_dial=raw_dial_cyc,
                dd_curr_eq=eff_dd_eq_cyc,
            )
            realized_today = Decimal(str(quota_full.get("realized_net_pnl_usd", "0")))
            if self._demo_high_growth.enabled:
                dhg_soft_q = (dhg_goal_usd_cyc * Decimal("0.70")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                if realized_today <= -dhg_brake_usd_cyc or (realized_today >= dhg_goal_usd_cyc and not strong_runner_eligible):
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = (
                        f"DEMO_DAILY_LOSS_BRAKE (${decimal_text(realized_today)} <= -${decimal_text(dhg_brake_usd_cyc)})"
                        if realized_today <= -dhg_brake_usd_cyc
                        else f"DEMO_SESSION_GOAL_REACHED (${decimal_text(realized_today)} >= ${decimal_text(dhg_goal_usd_cyc)})"
                    )
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": self._registry.active_model_id,
                        "cadence": self._last_cadence,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report
                base_mult = Decimal("0.50") if (strong_runner_eligible or realized_today >= dhg_soft_q) else Decimal("1.00")
                dhg_target = (
                    self._demo_high_growth.max_risk_pct
                    if regime_name == REGIME_STRONG_TREND
                    else self._demo_high_growth.target_risk_pct
                )
                dhg_ceil = max(Decimal("0.01"), self._router.barbell.max_stop_loss_equity_risk_pct)
                with localcontext() as ctx:
                    ctx.prec = 40
                    dhg_scale = min(Decimal("1.0000"), (dhg_target / dhg_ceil).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR))
                eff_mult = max(Decimal("0.05"), (base_mult * dhg_scale).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR))
            elif dial_eff is not None:
                dial_soft_q = Decimal(str(dial_eff["soft_goal_usd"]))
                dial_hard_q = Decimal(str(dial_eff["session_goal_usd"]))
                dial_loss_b = Decimal(str(dial_eff["daily_loss_brake_usd"]))
                if realized_today <= -dial_loss_b or (realized_today >= dial_hard_q and not strong_runner_eligible):
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = (
                        f"DIAL_DAILY_LOSS_BRAKE (${decimal_text(realized_today)} <= -${decimal_text(dial_loss_b)})"
                        if realized_today <= -dial_loss_b
                        else f"DIAL_SESSION_GOAL_REACHED (${decimal_text(realized_today)} >= ${decimal_text(dial_hard_q)})"
                    )
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": self._registry.active_model_id,
                        "cadence": self._last_cadence,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report
                base_mult = (
                    Decimal("0.50")
                    if (strong_runner_eligible or realized_today >= dial_soft_q)
                    else Decimal("1.00")
                )
                sink_live_exec = (
                    str(getattr(self._router, "execution_mode", "DEMO") or "DEMO").strip().upper() == "LIVE"
                    or bool(getattr(self._router, "live_trading_armed", False))
                )
                sink_dial_pct = Decimal(str(dial_eff["effective_risk_pct"]))
                if sink_live_exec:
                    sink_conf_ok = bool(dial_eff.get("live_high_risk_confirmed", False))
                    sink_conf_ceil = int(dial_eff.get("live_high_risk_confirmed_ceiling_bps", 0) or 0)
                    sink_live_max_bps = (
                        min(100, sink_conf_ceil)
                        if (sink_conf_ok and sink_conf_ceil >= HIGH_RISK_MIN_BPS)
                        else (HIGH_RISK_MIN_BPS - 1)
                    )
                    sink_dial_pct = min(sink_dial_pct, Decimal(sink_live_max_bps) / Decimal("100"))
                dial_risk_pct = min(
                    sink_dial_pct,
                    self._router.barbell.max_stop_loss_equity_risk_pct,
                    self._effective_stop_risk_ceiling_pct(),
                )
                with localcontext() as ctx:
                    ctx.prec = 40
                    dial_scale = (
                        dial_risk_pct / self._router.barbell.max_stop_loss_equity_risk_pct
                    ).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)
                if self._risk_gear_mode == RISK_GEAR_CONSERVATIVE:
                    dial_scale = min(dial_scale, Decimal(gear_info["risk_scale_factor"]))
                eff_mult = max(
                    Decimal("0.05"),
                    (base_mult * dial_scale).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR),
                )
            else:
                gear_soft_q = Decimal(gear_info["effective_soft_quota_usd"])
                gear_hard_q = Decimal(gear_info["effective_hard_quota_usd"])
                if realized_today >= gear_hard_q and not strong_runner_eligible:
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = f"DYNAMIC_GEAR_QUOTA_REACHED ({gear_info['active_gear']}: ${decimal_text(realized_today)} >= ${decimal_text(gear_hard_q)})"
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": self._registry.active_model_id,
                        "cadence": self._last_cadence,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report
                base_mult = Decimal("0.50") if (strong_runner_eligible or realized_today >= gear_soft_q) else risk_mult
                gear_scale = Decimal(gear_info["risk_scale_factor"])
                eff_mult = max(Decimal("0.05"), (base_mult * gear_scale).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR))
            lab_dec = self._pending_lab_decision
            if (
                lab_dec is not None
                and lab_dec.symbol == sym
                and lab_dec.side is side
                and not is_pyramid_add
            ):
                eff_mult = max(
                    Decimal("0.05"),
                    (eff_mult * lab_dec.risk_weight_multiplier).quantize(Decimal("0.0001"), rounding=ROUND_FLOOR),
                )
            else:
                lab_dec = None
            if (
                macro_guard is not None
                and macro_guard.get("enforced")
                and isinstance(macro_guard.get("risk_cap_bps"), int)
                and macro_guard["risk_cap_bps"] > 0
            ):
                macro_cap_pct = Decimal(macro_guard["risk_cap_bps"]) / Decimal("100")
                max_barbell_pct = max(Decimal("0.01"), self._router.barbell.max_stop_loss_equity_risk_pct)
                with localcontext() as ctx:
                    ctx.prec = 40
                    macro_scale_cap = (macro_cap_pct / max_barbell_pct).quantize(
                        Decimal("0.0001"), rounding=ROUND_FLOOR
                    )
                eff_mult = max(Decimal("0.05"), min(eff_mult, macro_scale_cap))
            params = self._protection_cfg(sym, eff_mult)
            t_sz = _tick_size(sym)
            spread = max(t_sz, ask - bid)
            entry_ref = ask if side is Side.BUY else bid
            if lab_dec is not None and lab_dec.sl_distance is not None and lab_dec.tp_distance is not None:
                params["sl_distance"] = max(t_sz, lab_dec.sl_distance.quantize(t_sz, rounding=ROUND_HALF_UP))
                params["tp_distance"] = max(t_sz * Decimal("2"), lab_dec.tp_distance.quantize(t_sz, rounding=ROUND_HALF_UP))
            if self._demo_high_growth.enabled and self._demo_high_growth.let_winners_run:
                live_atr = _compute_live_candle_atr((markets.get(sym) or {}).get("candles_m1"))
                if live_atr is not None and live_atr > Decimal("0"):
                    atr_sl = min(live_atr * Decimal("2.50"), entry_ref * Decimal("0.0100")).quantize(
                        t_sz, rounding=ROUND_HALF_UP
                    )
                    if atr_sl > params["sl_distance"]:
                        params["sl_distance"] = atr_sl
                        params["tp_distance"] = max(
                            params["tp_distance"],
                            (atr_sl * Decimal("2.20")).quantize(t_sz, rounding=ROUND_HALF_UP),
                        )
            if side is Side.BUY:
                sl_price = (bid - params["sl_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                tp_price = (ask + params["tp_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
            else:
                sl_price = (ask + params["sl_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
                tp_price = (bid - params["tp_distance"]).quantize(t_sz, rounding=ROUND_HALF_UP)
            # Bounded slippage collar so normal 2-5s tick movement during LLM reasoning does not
            # abort valid setups while capping worst-case fill slippage & stop-loss dollar risk.
            slip_collar = min(
                abs(entry_ref - sl_price) * Decimal("0.25"),
                max(spread * Decimal("3"), entry_ref * Decimal("0.0010")),
            )
            if side is Side.BUY:
                limit_ref = (entry_ref + slip_collar).quantize(t_sz, rounding=ROUND_HALF_UP)
                if limit_ref >= tp_price:
                    limit_ref = entry_ref
            else:
                limit_ref = max(t_sz, (entry_ref - slip_collar).quantize(t_sz, rounding=ROUND_HALF_UP))
                if limit_ref <= tp_price:
                    limit_ref = entry_ref

            qty = self._compute_quantity(
                symbol=sym,
                side=side,
                bid=limit_ref if side is Side.SELL else bid,
                ask=limit_ref if side is Side.BUY else ask,
                sl_price=sl_price,
                total_equity=deployable_eq,
                risk_multiplier=eff_mult,
                quotes_map=quotes_map,
            )
            st_ref = self._build_state_ref(ts)
            act_prefix = "add" if is_pyramid_add else "open"
            action_ref = f"ai-{act_prefix}-{sym.lower()}-{self._cycle_seq}"
            req_kind = ActionKind.ADD if is_pyramid_add else ActionKind.OPEN
            intent = ActionIntent(
                intent_id=f"intent-{action_ref}",
                scope=self._scope,
                decision_id=f"dec-{action_ref}",
                opportunity_id=f"opp-{action_ref}",
                action_ref=action_ref,
                source_state=st_ref,
                kind=req_kind,
                instrument_id=sym,
                origin=DecisionOrigin.ACTUAL_MODEL,
                created_at=ts,
                expires_at=st_ref.valid_until,
                quantity=qty,
                side=side,
                limit_price=None if is_pyramid_add else limit_ref,
                stop_price=sl_price,
                take_profit_price=tp_price,
                target_id=parent_ticket if is_pyramid_add else None,
                target_version=1 if is_pyramid_add else None,
            )

            active_id = self._registry.active_model_id
            req_timeframe = "H1" if is_pyramid_add else ("50ms" if fast_tick else ("M5" if regime_name == REGIME_STRONG_TREND else "M1"))
            eff_depth = self._registry.resolve_reasoning_effort(
                model_id=active_id,
                timeframe=req_timeframe,
                regime=regime_name,
                symbol=sym,
                is_pyramid_add=is_pyramid_add,
            )
            if self._demo_high_growth.enabled and active_id != "gemini-decision-1" and eff_depth == "low":
                eff_depth = "medium"
            self._last_regime = regime_name
            self._last_effective_effort = eff_depth
            self._last_pyramid_leg = is_pyramid_add

            if self._phase8_bridge is not None:
                p8_news_act = TradeActionType.ADD_POSITION if is_pyramid_add else TradeActionType.OPEN_NEW
                p8_news_pre = self._phase8_bridge.news_shield.evaluate(sym, p8_news_act, now_utc=ts)
                p8_prof_pre = self._phase8_bridge.smart_planner.profile_for(sym)
                q_pre = QuoteSnapshot(symbol=sym, bid=bid, ask=ask, timestamp_utc=ts)
                p8_pre_block: str | None = None
                if not p8_news_pre.allowed:
                    p8_pre_block = p8_news_pre.reason_code
                elif q_pre.spread_points(p8_prof_pre.point_size) > p8_prof_pre.max_spread_points:
                    p8_pre_block = SmartRefusalReason.SPREAD_GUARD_EXCEEDED.value
                if p8_pre_block is not None:
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = f"PHASE8_PRE_ENTRY_BLOCKED:{p8_pre_block}"
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": active_id,
                        "cadence": self._last_cadence,
                        "thinking_depth": eff_depth,
                        "regime": regime_name,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report

            if hasattr(self._router, "check_open_eligibility"):
                elig_ok, elig_reason = self._router.check_open_eligibility(
                    sym, equities=equities, peak_equity=peak_eq
                )
                if not elig_ok:
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = f"PRE_INFERENCE_ELIGIBILITY_BLOCKED: {elig_reason}"
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": active_id,
                        "cadence": self._last_cadence,
                        "thinking_depth": eff_depth,
                        "regime": regime_name,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report

            cd_key = (sym, side.value, bool(is_pyramid_add))
            utc_day = ts.strftime("%Y-%m-%d")
            if self._ai_inference_cooldown_seconds > 0.0:
                if self._ai_daily_cap_blocked_day == utc_day:
                    return self._build_wait_cycle_unlocked(
                        cycle_id=cycle_id,
                        ts=ts,
                        t0_ns=t0_ns,
                        active_id=active_id,
                        sym=sym,
                        reason=f"AI_DAILY_CALL_CAP_PAUSED ({utc_day}): 50ms stop-loss protection active; resets 00:00 UTC",
                        prot_updates=prot_updates,
                        quotes_map=quotes_map,
                        eff_depth=eff_depth,
                        regime_name=regime_name,
                    )
                until_ts = self._ai_cooldown_until.get(cd_key)
                if until_ts is not None and ts < until_ts:
                    rem_s = max(1, int((until_ts - ts).total_seconds()))
                    cd_why = self._ai_cooldown_reason.get(cd_key, "recent AI evaluation")
                    return self._build_wait_cycle_unlocked(
                        cycle_id=cycle_id,
                        ts=ts,
                        t0_ns=t0_ns,
                        active_id=active_id,
                        sym=sym,
                        reason=f"AI_INFERENCE_COOLDOWN ({sym} {side.value}: {rem_s}s remaining; {cd_why})",
                        prot_updates=prot_updates,
                        quotes_map=quotes_map,
                        eff_depth=eff_depth,
                        regime_name=regime_name,
                    )

            run_scout = bool(
                self._registry.fast_scout_enabled
                and active_id != "gemini-decision-1"
                and self._registry.is_model_ready("gemini-decision-1")
                and not is_pyramid_add
            )
            scout_q: list[dict[str, Any]] | None = None
            if run_scout:
                scout_q = [{
                    "market": sym,
                    "side": side.value,
                    "spread": decimal_text(ask - bid),
                    "setup": setup_note,
                    "choices": ["WAIT", action_ref],
                }]
            exec_gate_ref = self._execution_gate
            registry_ref = self._registry

        # Phase 1.5 (OUTSIDE self._lock!): Gemini Decision 1 Fast Scout HTTP check never blocks UI reads or 50ms stops
        scout: dict[str, Any] | None = None
        if run_scout and scout_q is not None:
            with self._inference_lock:
                try:
                    if isinstance(exec_gate_ref, DurableModelExecutionGate):
                        scout = registry_ref.scout_opportunities(
                            scout_q,
                            execution_gate=exec_gate_ref,
                            request_id=cycle_id,
                        )
                    else:
                        if hasattr(exec_gate_ref, "admit_scout_call"):
                            exec_gate_ref.admit_scout_call(model_id="gemini-decision-1", request_id=cycle_id, now=ts)
                        else:
                            scout_spec, _, _ = registry_ref.build_backend("gemini-decision-1")
                            scout_inv = ModelInvocation(
                                request_sha256=content_digest(scout_q),
                                model=scout_spec,
                                session_id=f"scout-{cycle_id}",
                                system_policy=SYSTEM_POLICY,
                                packet_json=canonical_bytes({"scout": scout_q}).decode("utf-8"),
                                budget=InferenceBudget(
                                    max_calls=1, max_input_tokens_per_call=4096, max_generated_tokens_per_call=64,
                                    max_seconds_per_call=10, max_total_seconds=10,
                                ),
                            )
                            exec_gate_ref(scout_inv)
                        scout = registry_ref.scout_opportunities(scout_q)
                except FrontierTransportError as scout_exc:
                    with self._lock:
                        registry_ref.record_call(
                            "gemini-decision-1",
                            latency_ms=max(1, (time.monotonic_ns() - t0_ns) // 1_000_000),
                            status="SCOUT_DEGRADED",
                        )
                    scout = {
                        "executed": False,
                        "reason": f"SCOUT_DEGRADED:{type(scout_exc).__name__}",
                        "wake_heavy_model": True,
                        "best_market": None,
                        "best_probability": None,
                        "decisions": [],
                    }
                except OperatorUnavailable as op_exc:
                    paused = self._handle_daily_call_cap_paused(
                        op_exc,
                        utc_day=utc_day,
                        cycle_id=cycle_id,
                        ts=ts,
                        t0_ns=t0_ns,
                        active_id=active_id,
                        sym=sym,
                        eff_depth=eff_depth,
                        regime_name=regime_name,
                        prot_updates=prot_updates,
                        quotes_map=quotes_map,
                    )
                    if paused is not None:
                        return paused
                    raise

        with self._lock:
            if scout is not None:
                self._last_scout = scout
            if self._governance_mode != GOVERNANCE_ACTIVE:
                self._last_action = "WAIT"
                self._last_symbol = sym
                self._last_reason = f"Aborted post-scout: governance shifted to {self._governance_mode}"
                self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": active_id,
                    "cadence": self._last_cadence,
                    "thinking_depth": eff_depth,
                    "regime": regime_name,
                    "action": "WAIT",
                    "symbol": sym,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report
            if scout is not None and scout.get("executed") and not scout.get("wake_heavy_model"):
                self._record_ai_cooldown_unlocked(cd_key, ts, "scout WAIT")
                self._last_action = "WAIT"
                self._last_symbol = sym
                self._last_reason = f"Gemini Decision 1 Fast Scout held WAIT on {sym}"
                self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": active_id,
                    "cadence": self._last_cadence,
                    "thinking_depth": eff_depth,
                    "regime": regime_name,
                    "action": "WAIT",
                    "symbol": sym,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            ev_id = f"ev-{cycle_id}-{sym.lower()}"
            chosen_strategy_id = (
                "ai-pyramid-runner"
                if is_pyramid_add
                else (
                    str(lab_dec.strategy_id)
                    if (lab_dec is not None and lab_dec.strategy_id)
                    else "ai-momentum-tp-sl"
                )
            )
            fact_obj: dict[str, Any] = {
                "new_risk": True,
                "management": True,
                "equity": decimal_text(total_eq),
                "peak_equity": decimal_text(peak_eq),
                "deployable_equity": decimal_text(deployable_eq),
                "bid": decimal_text(bid),
                "ask": decimal_text(ask),
                "signal": setup_note,
                "regime": regime_name,
                "strategy_id": chosen_strategy_id,
                "pyramid_leg": leg_index,
                "thinking_depth": eff_depth,
                "sl": decimal_text(sl_price),
                "tp": decimal_text(tp_price),
            }
            if self._adaptive_lab is not None and "qwen3" not in active_id.lower():
                sess_reg_prompt = (
                    lab_dec.snapshot.session_region
                    if (lab_dec is not None and lab_dec.snapshot is not None)
                    else "NEW_YORK"
                )
                base_fact_len = len(canonical_bytes(fact_obj))
                nb_budget = max(120, min(680, 990 - base_fact_len))
                fact_obj["field_notebook"] = self._adaptive_lab.build_prompt_memory_block(
                    symbol=sym,
                    session_region=sess_reg_prompt,
                    entry_regime=regime_name,
                    strategy_id=chosen_strategy_id,
                    max_bytes=nb_budget,
                )
            req_facts: list[DecisionFact] = [
                DecisionFact(
                    f"observed-{cycle_id}",
                    "Observed market and barbell equity",
                    canonical_bytes(fact_obj).decode("utf-8"),
                    (ev_id,),
                )
            ]
            if "qwen3" not in active_id.lower():
                dir_fit_val = (
                    str(macro_guard.get("directional_fit") or "NEUTRAL")
                    if macro_guard is not None
                    else "NEUTRAL"
                )
                dir_usd_val = (
                    str(macro_guard.get("usd_bias") or "NEUTRAL")
                    if macro_guard is not None
                    else "NEUTRAL"
                )
                macro_two_way_obj: dict[str, Any] = {
                    "side": side.value,
                    "profit_mechanism": (
                        "BUY_PROFITS_WHEN_PRICE_RISES"
                        if side.value == "BUY"
                        else "SELL_PROFITS_WHEN_PRICE_FALLS"
                    ),
                    "principle": (
                        "Two-way profit rule: BUY earns on rising prices; SELL earns on falling prices. "
                        "Mastering both rising (BUY) and falling (SELL) moves maximizes balance growth."
                    ),
                    "macro_directional_fit": dir_fit_val,
                    "macro_usd_bias": dir_usd_val,
                }
                if self._adaptive_lab is not None:
                    dm_lab = self._adaptive_lab.directional_mastery_summary()
                    macro_two_way_obj["buy_record"] = f"{dm_lab['buy_wins']}/{dm_lab['buy_trades']} ({dm_lab['buy_win_rate_pct']}%)"
                    macro_two_way_obj["sell_record"] = f"{dm_lab['sell_wins']}/{dm_lab['sell_trades']} ({dm_lab['sell_win_rate_pct']}%)"
                macro_radar_prompt = getattr(self, "_macro_radar", None)
                if macro_radar_prompt is not None:
                    m_prompt = macro_radar_prompt.compact_summary(now=ts)
                    if m_prompt.get("enabled") and m_prompt.get("fresh"):
                        macro_two_way_obj["macro_weather"] = {
                            "weather_level": m_prompt["weather_level"],
                            "advisory_action": m_prompt["advisory_action"],
                            "usd_bias": m_prompt["usd_bias"],
                            "risk_sentiment": m_prompt["risk_sentiment"],
                            "uncertainty_level": m_prompt["uncertainty_level"],
                            "max_odds_jump_pct": m_prompt["max_odds_jump_pct"],
                            "proposed_trade_fit": dir_fit_val,
                        }
                        macro_radar_prompt.record_ai_usage(
                            usage_kind="AI_MODEL_ANALYSIS",
                            symbol=sym,
                            detail=f"Injected Kalshi & Polymarket {m_prompt['weather_level']} / {m_prompt['usd_bias']} into {active_id}",
                            now=ts,
                        )
                req_facts.append(
                    DecisionFact(
                        f"two-way-macro-{cycle_id}",
                        "Two-way BUY/SELL profit mastery and Kalshi/Polymarket weather",
                        canonical_bytes(macro_two_way_obj).decode("utf-8"),
                        (ev_id,),
                    )
                )
            req = DecisionRequest(
                request_id=f"req-{cycle_id}",
                opportunity_set_id=f"set-{cycle_id}",
                state=st_ref,
                options=(
                    ActionOption(
                        action_ref,
                        chosen_strategy_id,
                        req_timeframe,
                        f"{req_kind.value} {side.value} {sym} {setup_note}"[:200],
                        intent,
                    ),
                ),
                facts=tuple(req_facts),
                evidence=(EvidenceReference(ev_id, EvidenceKind.OBSERVATION, "autonomous-ai-trader", content_digest(fact_obj), ts),),
            )
            max_gen = 12288 if eff_depth == "high" else (6144 if eff_depth == "medium" else 2048)
            spec, backend, verifier = self._registry.build_backend(
                active_id,
                reasoning_effort=eff_depth,
                execution_gate=self._execution_gate if isinstance(self._execution_gate, DurableModelExecutionGate) else None,
            )
            adapter = ActualModelDecisionAdapter(
                adapter_id=f"adapter-{active_id.replace(':', '-')}",
                model=spec,
                budget=InferenceBudget(
                    max_calls=1,
                    max_input_tokens_per_call=16_384,
                    max_generated_tokens_per_call=max_gen,
                    max_seconds_per_call=25,
                    max_total_seconds=25,
                ),
                backend=backend,
                receipt_verifier=verifier,
                execution_gate=self._execution_gate,
                clock=self._clock,
            )

        # Phase 2 (OUTSIDE self._lock!): non-blocking 50ms stop protection remains free while AI thinks
        with self._inference_lock:
            try:
                dec_result = adapter.decide(req)
            except FrontierTransportError as exc:
                with self._lock:
                    self._veto_count += 1
                    self._last_error = str(exc)
                    self._registry.record_call(
                        active_id,
                        latency_ms=max(1, (time.monotonic_ns() - t0_ns) // 1_000_000),
                        status="TRANSPORT_ERROR",
                        reasoning_effort=eff_depth,
                    )
                raise
            except OperatorUnavailable as op_exc:
                paused = self._handle_daily_call_cap_paused(
                    op_exc,
                    utc_day=utc_day,
                    cycle_id=cycle_id,
                    ts=ts,
                    t0_ns=t0_ns,
                    active_id=active_id,
                    sym=sym,
                    eff_depth=eff_depth,
                    regime_name=regime_name,
                    prot_updates=prot_updates,
                    quotes_map=quotes_map,
                )
                if paused is not None:
                    return paused
                raise

        # Phase 3 (re-acquire self._lock): verify governance still active -> Valve -> dual-shield execution
        call_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
        with self._lock:
            self._registry.record_call(active_id, latency_ms=call_ms, status="OK", reasoning_effort=eff_depth)
            if self._governance_mode != GOVERNANCE_ACTIVE:
                self._last_action = "WAIT"
                self._last_symbol = sym
                self._last_reason = f"Aborted post-inference: governance shifted to {self._governance_mode}"
                self._last_cycle_ms = call_ms
                return {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": active_id,
                    "cadence": self._last_cadence,
                    "thinking_depth": eff_depth,
                    "regime": regime_name,
                    "action": "WAIT",
                    "symbol": sym,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }

            chosen_ref = dec_result.selection.selected_action_ref
            if chosen_ref is None:
                self._record_ai_cooldown_unlocked(cd_key, ts, "model WAIT")
                self._last_action = "WAIT"
                self._last_symbol = sym
                self._last_reason = dec_result.selection.reason
                self._last_cycle_ms = call_ms
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": active_id,
                    "cadence": self._last_cadence,
                    "thinking_depth": eff_depth,
                    "regime": regime_name,
                    "action": "WAIT",
                    "symbol": sym,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            corr_guard_ok, corr_guard_reason = evaluate_cross_market_offset_guard(
                candidate_symbol=sym,
                candidate_side=side,
                open_positions=list(self._open_position_meta.values()),
                price_history=self._build_correlation_price_history(markets),
                is_pyramid_add=is_pyramid_add,
            )
            if not corr_guard_ok:
                self._record_ai_cooldown_unlocked(cd_key, ts, "correlation offset veto")
                self._veto_count += 1
                self._last_action = "WAIT"
                self._last_symbol = sym
                self._last_reason = corr_guard_reason
                self._last_cycle_ms = call_ms
                self._recent_actions.appendleft({
                    "observed_at": _iso(ts),
                    "kind": "CORRELATION_VETO",
                    "symbol": sym,
                    "detail": corr_guard_reason,
                })
                if self._parallel_tiers is not None and quotes_map:
                    self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                report = {
                    "schema": "cas-forex.ai-cycle/1",
                    "cycle_id": cycle_id,
                    "observed_at": _iso(ts),
                    "model_id": active_id,
                    "cadence": self._last_cadence,
                    "thinking_depth": eff_depth,
                    "regime": regime_name,
                    "action": "WAIT",
                    "symbol": sym,
                    "reason": self._last_reason,
                    "valve_score": self._last_valve_score,
                    "protection_updates": prot_updates,
                }
                self._append_journal_cycle(report)
                return report

            class _ModelProposal:
                __slots__ = ("request", "result", "intent")

                def __init__(self, r: DecisionRequest, d: Any, i: ActionIntent) -> None:
                    self.request = r
                    self.result = d
                    self.intent = i

            eq_bundle_post = self._router_equity_bundle_unlocked()
            equities = eq_bundle_post["equities"]
            total_eq = eq_bundle_post["total_eq"]
            current_view = self._build_valve_view(
                total_eq=eq_bundle_post["eff_dd_eq"],
                peak_eq=eq_bundle_post["eff_dd_peak"],
                new_risk_permission="ALLOWED",
                management_permission="ALLOWED",
                scope_id=eq_bundle_post.get("eff_dd_scope"),
            )
            proposal_box = _ModelProposal(req, dec_result, intent)
            if self._phase8_bridge is not None:
                p8_prof_post = self._phase8_bridge.smart_planner.profile_for(sym)
                q_post = QuoteSnapshot(symbol=sym, bid=bid, ask=ask, timestamp_utc=ts)
                stop_dist_pts_post = max(
                    Decimal("0.01"),
                    abs(limit_ref - sl_price) / p8_prof_post.point_size,
                )
                eff_risk_pct_post = min(
                    self._effective_stop_risk_ceiling_pct(),
                    max(
                        Decimal("0.01"),
                        (self._router.barbell.max_stop_loss_equity_risk_pct * eff_mult).quantize(
                            Decimal("0.0001"), rounding=ROUND_FLOOR
                        ),
                    ),
                )
                open_pyr_post = sum(
                    1
                    for m in self._open_position_meta.values()
                    if m.get("symbol") == sym and m.get("side") == side.value
                )
                raw_max_open_p8 = (
                    int(dial_eff["max_open_trades"])
                    if (dial_eff is not None and "max_open_trades" in dial_eff)
                    else MAX_PYRAMID_LEGS
                )
                if self._demo_high_growth.enabled:
                    raw_max_open_p8 = max(raw_max_open_p8, 3) if self._demo_high_growth.pyramiding_enabled else 1
                max_open_post = min(8, max(1, raw_max_open_p8))
                max_loss_cap_post = (
                    dhg_brake_usd_cyc
                    if self._demo_high_growth.enabled
                    else (
                        Decimal(str(dial_eff["daily_loss_brake_usd"]))
                        if dial_eff is not None
                        else Decimal(str(quota_full.get("max_daily_loss_usd", "1000.00") or "1000.00"))
                    )
                )
                daily_rem_post = max_loss_cap_post + realized_today
                raw_dd_post = (
                    compute_drawdown_pct(eq_bundle_post["eff_dd_eq"], eq_bundle_post["eff_dd_peak"])
                    if (eq_bundle_post["eff_dd_peak"] > Decimal("0") and eq_bundle_post["eff_dd_eq"] > Decimal("0"))
                    else Decimal("0.00")
                )
                curr_dd_post = (
                    raw_dd_post.quantize(Decimal("0.0000000001"), rounding=ROUND_CEILING)
                    if raw_dd_post > Decimal("0")
                    else Decimal("0.00")
                )
                p8_view_post = {k: v for k, v in current_view.items() if k != "policy"}
                p8_view_post["policy"] = {
                    "new_risk_permission": "ALLOWED",
                    "management_permission": "ALLOWED",
                    "max_drawdown_pct": current_view["policy"]["max_drawdown_pct"],
                }
                p8_dec = self._phase8_bridge.evaluate_pre_entry(
                    broker_id=self._resolve_phase8_broker_id(getattr(self._router, "active_broker_id", None)),
                    symbol=sym,
                    side=side,
                    equity_usd=deployable_eq,
                    stop_distance_points=stop_dist_pts_post,
                    risk_pct=eff_risk_pct_post,
                    quote=q_post,
                    account_state=p8_view_post,
                    proposal=proposal_box,
                    open_pyramid_count=open_pyr_post,
                    max_open_trades=max_open_post,
                    daily_loss_remaining_usd=daily_rem_post,
                    drawdown_pct=curr_dd_post,
                    now_utc=ts,
                )
                if not p8_dec.allowed and p8_dec.reason_code != SmartRefusalReason.VALVE_REFUSAL.value:
                    self._record_ai_cooldown_unlocked(cd_key, ts, f"phase8:{p8_dec.reason_code}")
                    self._veto_count += 1
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = f"PHASE8_PRE_ENTRY_BLOCKED:{p8_dec.reason_code}"
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(quotes=quotes_map, signal=None, now=ts)
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": active_id,
                        "cadence": self._last_cadence,
                        "thinking_depth": eff_depth,
                        "regime": regime_name,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report
            try:
                valve_dec = self._valve_gate.require_admissible(
                    proposal_box, current_view=current_view, now=ts
                )
            except ValveRefusalError:
                if self._adaptive_lab is not None:
                    self._adaptive_lab.record_valve_veto()
                self._record_ai_cooldown_unlocked(cd_key, ts, "valve veto")
                self._veto_count += 1
                self._last_action = "VALVE_VETOED"
                self._last_symbol = sym
                self._last_reason = f"ForexMetaValveGate vetoed {active_id} {req_kind.value} proposal on {sym}"
                raise

            if dial_eff is not None:
                min_prob_req = max(
                    MIN_CONSTITUTIONAL_VALVE_PROB,
                    Decimal(str(dial_eff["min_signal_prob"])),
                )
                obs_prob = Decimal(f"{valve_dec.mlp_score:.8f}")
                if obs_prob < min_prob_req:
                    self._record_ai_cooldown_unlocked(cd_key, ts, "dial min_signal_prob")
                    self._veto_count += 1
                    self._last_valve_score = decimal_text(obs_prob)
                    self._last_action = "WAIT"
                    self._last_symbol = sym
                    self._last_reason = (
                        f"DIAL_MIN_SIGNAL_PROB (mlp_score={valve_dec.mlp_score:.4f} < "
                        f"{min_prob_req} at {dial_eff['effective_risk_pct']}% {dial_eff['effective_label']})"
                    )
                    self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)
                    if self._parallel_tiers is not None and quotes_map:
                        self._parallel_tiers.process_tick(
                            quotes=quotes_map,
                            signal={
                                "symbol": sym,
                                "side": side.value,
                                "stop_price": decimal_text(sl_price),
                                "take_profit_price": decimal_text(tp_price),
                                "regime": regime_name,
                            },
                            now=ts,
                        )
                    report = {
                        "schema": "cas-forex.ai-cycle/1",
                        "cycle_id": cycle_id,
                        "observed_at": _iso(ts),
                        "model_id": active_id,
                        "cadence": self._last_cadence,
                        "thinking_depth": eff_depth,
                        "regime": regime_name,
                        "action": "WAIT",
                        "symbol": sym,
                        "reason": self._last_reason,
                        "valve_score": self._last_valve_score,
                        "protection_updates": prot_updates,
                    }
                    self._append_journal_cycle(report)
                    return report

            # Execute protected broker leg via OrderIntent(OPEN) bound to ADD/OPEN ValveDecision
            broker_order = OrderIntent(
                order_id=str(intent.intent_id),
                action_ref=str(intent.action_ref),
                kind=ActionKind.OPEN,
                symbol=sym,
                quantity_units=qty,
                side=side,
                stop_price=sl_price,
                limit_price=limit_ref,
                take_profit_price=tp_price,
            )
            try:
                exec_res = self._router.execute_open(broker_order, valve_decision=valve_dec)
                if exec_res.result.receipt is not None and not exec_res.result.receipt.accepted:
                    raise Mt5BridgeError(
                        f"{exec_res.executed_on} rejected OPEN {sym} "
                        f"(retcode={exec_res.result.receipt.retcode}: {exec_res.result.receipt.message})"
                    )
            finally:
                self._record_ai_cooldown_unlocked(cd_key, ts, "post-execution")
            ticket = (
                exec_res.result.receipt.position_ticket
                if exec_res.result.receipt is not None and exec_res.result.receipt.position_ticket
                else ((exec_res.result.oanda_receipt or {}).get("fill_transaction_id") or action_ref)
            )
            fill_px = (
                exec_res.result.receipt.price
                if exec_res.result.receipt is not None and exec_res.result.receipt.price is not None
                else entry_ref
            )
            self._open_position_meta[str(ticket)] = {
                "ticket": str(ticket),
                "broker_id": exec_res.executed_on,
                "symbol": sym,
                "side": side.value,
                "volume_lots": decimal_text(exec_res.result.receipt.volume_lots) if exec_res.result.receipt and exec_res.result.receipt.volume_lots else "1",
                "entry_price": decimal_text(fill_px),
                "stop_loss": decimal_text(sl_price),
                "take_profit": decimal_text(tp_price),
                "initial_sl_distance": decimal_text(
                    abs(fill_px - sl_price) if abs(fill_px - sl_price) > Decimal("0") else params["sl_distance"]
                ),
                "profit": "0",
                "protection_stage": "INITIAL_SL",
                "leg_index": leg_index,
                "pyramid_parent_ticket": parent_ticket,
                "regime": regime_name,
                "thinking_depth": eff_depth,
            }
            self._peak_favorable[str(ticket)] = fill_px
            self._protection_stage[str(ticket)] = "INITIAL_SL"
            if self._adaptive_lab is not None:
                try:
                    est_risk_usd = max(
                        Decimal("10.00"),
                        (deployable_eq * self._router.barbell.max_stop_loss_equity_risk_pct * eff_mult) / Decimal("100"),
                    )
                    self._adaptive_lab.register_open_trade(
                        ticket=str(ticket),
                        strategy_id=chosen_strategy_id,
                        symbol=sym,
                        side=side,
                        entry_price=fill_px,
                        initial_sl_distance=abs(fill_px - sl_price) if abs(fill_px - sl_price) > Decimal("0") else params["sl_distance"],
                        risk_budget_usd=est_risk_usd,
                        snapshot=lab_dec.snapshot if lab_dec is not None else None,
                        now=ts,
                    )
                except Exception as exc_reg_lab:
                    logger.warning("adaptive lab open registration skipped for %s: %s", ticket, type(exc_reg_lab).__name__)
            if self._phase8_bridge is not None:
                try:
                    filled_lots_p8 = (
                        exec_res.result.receipt.volume_lots
                        if (exec_res.result.receipt is not None and exec_res.result.receipt.volume_lots)
                        else Decimal("0.01")
                    )
                    self._phase8_bridge.record_broker_fill_or_close(
                        broker_id=self._resolve_phase8_broker_id(exec_res.executed_on),
                        symbol=sym,
                        event_type=ExecutionEventType.FILL,
                        event_id=f"fill-{cycle_id}-{ticket}",
                        order_id=str(intent.intent_id),
                        position_ticket=str(ticket),
                        side=side,
                        quantity_lots=filled_lots_p8,
                        price=fill_px,
                        realized_pnl_usd=Decimal("0.00"),
                        current_equity_usd=total_eq if total_eq > Decimal("0") else None,
                        now_utc=ts,
                    )
                except Exception as exc_p8f:
                    logger.warning("phase8 open fill publish skipped for %s: %s", ticket, type(exc_p8f).__name__)

            v_score_str = decimal_text(Decimal(f"{valve_dec.mlp_score:.8f}"))
            self._last_valve_score = v_score_str
            self._last_action = f"{req_kind.value}_{side.value}"
            self._last_symbol = sym
            self._last_reason = (
                f"{dec_result.selection.reason} [exec={exec_res.executed_on} "
                f"leg={leg_index} depth={eff_depth} SL={decimal_text(sl_price)} TP={decimal_text(tp_price)}]"
            )
            self._last_cycle_ms = max(1, (time.monotonic_ns() - t0_ns) // 1_000_000)

            if self._parallel_tiers is not None and quotes_map:
                self._parallel_tiers.process_tick(
                    quotes=quotes_map,
                    signal={
                        "symbol": sym,
                        "side": side.value,
                        "stop_price": decimal_text(sl_price),
                        "take_profit_price": decimal_text(tp_price),
                        "regime": regime_name,
                    },
                    now=ts,
                )

            if (
                self._option_b_demo is not None
                and sym in ("NAS100", "US30", "SPX500", "XAUUSD")
                and callable(getattr(self._option_b_demo, "mirror_entry_signal", None))
            ):
                try:
                    ob_stop_pts = max(
                        Decimal("1.00"),
                        abs(entry_ref - sl_price).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
                    )
                    ob_tp_pts = max(
                        Decimal("1.00"),
                        abs(tp_price - entry_ref).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
                    )
                    if self._demo_high_growth.enabled and self._demo_high_growth.let_winners_run:
                        ob_tp_pts = max(
                            ob_tp_pts,
                            (ob_stop_pts * Decimal("2.20")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
                        )
                    ob_risk = self._demo_high_growth.target_risk_pct if self._demo_high_growth.enabled else None
                    self._option_b_demo.mirror_entry_signal(
                        symbol=sym,
                        side=side.value,
                        stop_distance_points=ob_stop_pts,
                        take_profit_points=ob_tp_pts,
                        risk_pct=ob_risk,
                        reason=f"AUTONOMOUS_AI_{regime_name}",
                        now_utc=ts,
                    )
                except Exception as exc_ob:
                    logger.debug("option_b_demo mirror skipped for %s: %s", sym, type(exc_ob).__name__)

            entry_log = {
                "cycle_id": cycle_id,
                "observed_at": _iso(ts),
                "model_id": active_id,
                "action": self._last_action,
                "symbol": sym,
                "executed_on": exec_res.executed_on,
                "ticket": str(ticket),
                "stop_loss": decimal_text(sl_price),
                "take_profit": decimal_text(tp_price),
                "leg_index": leg_index,
                "pyramid_parent_ticket": parent_ticket,
                "regime": regime_name,
                "thinking_depth": eff_depth,
                "valve_score": v_score_str,
                "reason": self._last_reason[:200],
            }
            self._recent_actions.appendleft(entry_log)
            if self._telegram_notifier is not None:
                try:
                    open_lots = (
                        decimal_text(exec_res.result.receipt.volume_lots)
                        if (exec_res.result.receipt is not None and exec_res.result.receipt.volume_lots)
                        else "1"
                    )
                    self._telegram_notifier.notify_trade_opened(
                        execution_mode=str(self._router.execution_mode),
                        broker_id=str(exec_res.executed_on),
                        symbol=sym,
                        side=side.value,
                        volume_lots=open_lots,
                        entry_price=decimal_text(fill_px),
                        stop_loss=decimal_text(sl_price),
                        take_profit=decimal_text(tp_price),
                    )
                except Exception as exc_tg_op:
                    logger.warning("Telegram open notification skipped: %s", type(exc_tg_op).__name__)
            report = {
                "schema": "cas-forex.ai-cycle/1",
                **entry_log,
                "cadence": self._last_cadence,
                "protection_updates": prot_updates,
            }
            self._append_journal_cycle(report)
            return report

    def pause_new_risk(self, *, reason: str = "Overseer paused new entries", now: datetime | None = None) -> dict[str, Any]:
        with self._lock:
            self._governance_mode = GOVERNANCE_PAUSED_NEW_RISK
            self._governance_reason = str(reason)[:240]
        return self.status_snapshot(now=now)

    def resume_autonomous(self, *, reason: str = "Overseer resumed autonomous loop", now: datetime | None = None) -> dict[str, Any]:
        ts = self._now(now)
        with self._lock:
            equities = self._router.equities()
            total_eq = self._router.barbell.total_equity(equities)
            ps_res = self._principal_surplus_metrics(total_eq)
            allowed, veto_code, _ = self._quota.evaluate_new_risk(
                ActionKind.OPEN,
                now=ts,
                starting_equity=total_eq,
                in_recovery_mode=bool(ps_res["in_recovery_mode"]),
            )
            if not allowed:
                self._governance_mode = GOVERNANCE_PAUSED_NEW_RISK
                self._governance_reason = f"Cannot resume while {veto_code} is active"
            else:
                self._governance_mode = GOVERNANCE_ACTIVE
                self._governance_reason = str(reason)[:240]
        return self.status_snapshot(now=ts)

    def stop_automation(self, *, reason: str = "Overseer stopped autonomous loop", now: datetime | None = None) -> dict[str, Any]:
        with self._lock:
            self._governance_mode = GOVERNANCE_STOPPED
            self._governance_reason = str(reason)[:240]
        return self.status_snapshot(now=now)

    def emergency_close_all(self, *, reason: str = "Overseer reviewed emergency close all", now: datetime | None = None) -> dict[str, Any]:
        ts = self._now(now)
        closed_tickets: list[str] = []
        close_errors: list[Exception] = []
        deferred_em_vault: list[tuple[str, str, str, Decimal, str, Decimal, Decimal | None]] = []
        deferred_em_p8: list[tuple[str, str, str, Side, Decimal, Decimal, Decimal, Decimal]] = []
        v_snap_em = self._read_vault_snapshot_outside_lock()
        with self._lock:
            self._governance_mode = GOVERNANCE_PAUSED_NEW_RISK
            self._governance_reason = str(reason)[:240]
            equities = self._router.equities()
            total_eq = self._router.barbell.total_equity(equities)
            peak_eq = self._router.peak_equity() or total_eq
            for broker_id, venue in list(self._router.venues.items()):
                if isinstance(venue, Mt5PaperBrokerVenue):
                    if venue.account is None:
                        continue
                    try:
                        venue.probe()
                        open_positions = tuple(venue.positions)
                    except Exception as exc_probe:
                        close_errors.append(exc_probe)
                        continue
                    for pos in open_positions:
                        try:
                            self._cycle_seq += 1
                            st_ref = self._build_state_ref(ts)
                            tick = venue._transport.symbol_tick(pos.symbol)
                            units = venue._calc.lots_to_units(pos.volume_lots, symbol=pos.symbol)
                            action_ref = f"overseer-close-{pos.ticket}-{self._cycle_seq}"
                            intent = ActionIntent(
                                intent_id=f"intent-{action_ref}",
                                scope=self._scope,
                                decision_id=f"dec-{action_ref}",
                                opportunity_id=f"opp-{action_ref}",
                                action_ref=action_ref,
                                source_state=st_ref,
                                kind=ActionKind.CLOSE,
                                instrument_id=pos.symbol,
                                origin=DecisionOrigin.OWNER_REVIEWED,
                                created_at=ts,
                                expires_at=st_ref.valid_until,
                                quantity=units,
                                side=Side.SELL if pos.side is Side.BUY else Side.BUY,
                                target_id=pos.ticket,
                                target_version=1,
                            )
                            dec = self._make_valve_request_and_clear(
                                intent=intent,
                                strategy_id="overseer-emergency-close",
                                timeframe="M1",
                                label=f"Close {pos.ticket}",
                                reason=reason,
                                bid=tick.bid,
                                ask=tick.ask,
                                total_eq=total_eq,
                                peak_eq=peak_eq,
                                position_side=pos.side,
                                now=ts,
                            )
                            order = OrderIntent.from_action_intent(intent, symbol=pos.symbol, position_ticket=pos.ticket)
                            self._router.execute_management(broker_id, order, valve_decision=dec)
                            eq_em_after = self._router.barbell.total_equity(self._router.equities())
                            ps_em = self._principal_surplus_metrics(eq_em_after, v_snap=v_snap_em)
                            q_em = self._quota.record_realized_trade(
                                pos.profit,
                                symbol=pos.symbol,
                                ticket=pos.ticket,
                                trade_id=pos.ticket,
                                broker_id=broker_id,
                                starting_equity=eq_em_after,
                                now=ts,
                                in_recovery_mode=bool(ps_em["in_recovery_mode"]),
                            )
                            if pos.profit > Decimal("0"):
                                deferred_em_vault.append((
                                    pos.ticket,
                                    pos.symbol,
                                    broker_id,
                                    pos.profit,
                                    str(q_em.get("session_date", "")),
                                    eq_em_after,
                                    ps_em["configured_initial_capital_usd"],
                                ))
                            if self._phase8_bridge is not None:
                                em_px = tick.bid if pos.side is Side.BUY else tick.ask
                                deferred_em_p8.append((
                                    broker_id,
                                    pos.symbol,
                                    str(pos.ticket),
                                    pos.side,
                                    pos.volume_lots,
                                    em_px,
                                    pos.profit,
                                    eq_em_after,
                                ))
                            self._open_position_meta.pop(pos.ticket, None)
                            closed_tickets.append(pos.ticket)
                        except Exception as exc_close:
                            close_errors.append(exc_close)
                elif isinstance(venue, OandaPracticeFallbackVenue):
                    if venue.summary is None:
                        continue
                    try:
                        oanda_positions = tuple(venue.positions(now=ts, refresh=True))
                    except Exception as exc_oprobe:
                        close_errors.append(exc_oprobe)
                        continue
                    for pos in oanda_positions:
                        try:
                            self._cycle_seq += 1
                            st_ref = self._build_state_ref(ts)
                            exact_units = venue.position_units(pos.ticket) if callable(getattr(venue, "position_units", None)) else None
                            if exact_units is None or exact_units <= Decimal("0"):
                                csize = (
                                    MT5_GOLD_CONTRACT_SIZE
                                    if pos.symbol == "XAUUSD"
                                    else (MT5_INDEX_CONTRACT_SIZE if pos.symbol in INDEX_INSTRUMENTS else MT5_CONTRACT_SIZE)
                                )
                                exact_units = (pos.volume_lots * csize).normalize()
                            try:
                                o_bid, o_ask = venue.symbol_quote(pos.symbol, now=ts)
                            except Exception:
                                fallback_px = pos.price_open if pos.price_open > Decimal("0") else Decimal("1")
                                o_bid, o_ask = fallback_px, fallback_px
                            action_ref = f"overseer-close-oanda-{pos.ticket}-{self._cycle_seq}"
                            intent = ActionIntent(
                                intent_id=f"intent-{action_ref}",
                                scope=self._scope,
                                decision_id=f"dec-{action_ref}",
                                opportunity_id=f"opp-{action_ref}",
                                action_ref=action_ref,
                                source_state=st_ref,
                                kind=ActionKind.CLOSE,
                                instrument_id=pos.symbol,
                                origin=DecisionOrigin.OWNER_REVIEWED,
                                created_at=ts,
                                expires_at=st_ref.valid_until,
                                quantity=exact_units,
                                side=Side.SELL if pos.side is Side.BUY else Side.BUY,
                                target_id=pos.ticket,
                                target_version=1,
                            )
                            dec = self._make_valve_request_and_clear(
                                intent=intent,
                                strategy_id="overseer-emergency-close",
                                timeframe="M1",
                                label=f"Close OANDA {pos.ticket}",
                                reason=reason,
                                bid=o_bid,
                                ask=o_ask,
                                total_eq=total_eq,
                                peak_eq=peak_eq,
                                position_side=pos.side,
                                now=ts,
                            )
                            order = OrderIntent.from_action_intent(intent, symbol=pos.symbol, position_ticket=pos.ticket)
                            exec_res = self._router.execute_management(broker_id, order, valve_decision=dec)
                            realized_pnl = pos.profit
                            o_rcpt = exec_res.oanda_receipt if isinstance(exec_res.oanda_receipt, Mapping) else None
                            if o_rcpt is not None:
                                for pnl_key in ("realized_pnl", "pl"):
                                    raw_pl = o_rcpt.get(pnl_key)
                                    if raw_pl is not None and str(raw_pl).strip():
                                        try:
                                            parsed_pl = Decimal(str(raw_pl))
                                            if parsed_pl.is_finite():
                                                realized_pnl = parsed_pl
                                                break
                                        except (InvalidOperation, ValueError, TypeError):
                                            logger.debug("Ignored non-decimal OANDA realized_pnl field %r", pnl_key)
                            eq_em_after = self._router.barbell.total_equity(self._router.equities())
                            ps_em = self._principal_surplus_metrics(eq_em_after, v_snap=v_snap_em)
                            q_em = self._quota.record_realized_trade(
                                realized_pnl,
                                symbol=pos.symbol,
                                ticket=pos.ticket,
                                trade_id=pos.ticket,
                                broker_id=broker_id,
                                starting_equity=eq_em_after,
                                now=ts,
                                in_recovery_mode=bool(ps_em["in_recovery_mode"]),
                            )
                            if realized_pnl > Decimal("0"):
                                deferred_em_vault.append((
                                    pos.ticket,
                                    pos.symbol,
                                    broker_id,
                                    realized_pnl,
                                    str(q_em.get("session_date", "")),
                                    eq_em_after,
                                    ps_em["configured_initial_capital_usd"],
                                ))
                            if self._phase8_bridge is not None:
                                em_opx = o_bid if pos.side is Side.BUY else o_ask
                                deferred_em_p8.append((
                                    broker_id,
                                    pos.symbol,
                                    str(pos.ticket),
                                    pos.side,
                                    pos.volume_lots,
                                    em_opx,
                                    realized_pnl,
                                    eq_em_after,
                                ))
                            self._open_position_meta.pop(pos.ticket, None)
                            closed_tickets.append(pos.ticket)
                        except Exception as exc_oclose:
                            close_errors.append(exc_oclose)
        if deferred_em_p8 and self._phase8_bridge is not None:
            for brk_e, sym_e, tkt_e, side_e, lots_e, px_e, pnl_e, eq_e in deferred_em_p8:
                try:
                    norm_b = self._resolve_phase8_broker_id(brk_e)
                    self._phase8_bridge.dispatch_protective_action(
                        broker_id=norm_b,
                        symbol=sym_e,
                        action=TradeActionType.EMERGENCY_CLOSE_ALL,
                        order_id=f"em-ord-{tkt_e}",
                        position_ticket=tkt_e,
                        side=side_e,
                        quantity_lots=lots_e,
                        price=px_e,
                        reason=str(reason)[:200],
                        now_utc=ts,
                    )
                    self._phase8_bridge.record_broker_fill_or_close(
                        broker_id=norm_b,
                        symbol=sym_e,
                        event_type=ExecutionEventType.CLOSE_MANUAL,
                        event_id=f"em-close-{tkt_e}-{int(ts.timestamp() * 1000)}",
                        order_id=f"em-ord-{tkt_e}",
                        position_ticket=tkt_e,
                        side=side_e,
                        quantity_lots=lots_e,
                        price=px_e,
                        realized_pnl_usd=pnl_e,
                        current_equity_usd=eq_e if eq_e > Decimal("0") else None,
                        now_utc=ts,
                    )
                except Exception as exc_emp8:
                    logger.warning("emergency_close_all phase8 publish skipped for %s: %s", tkt_e, type(exc_emp8).__name__)
        if closed_tickets and self._profit_vault is not None:
            try:
                comp_cap_em = self._compounding_starting_principal_ro()
                for t_id, sym_e, brk_e, pnl_e, sdate_e, eq_e, cap_e in deferred_em_vault:
                    eff_cap_e = cap_e if cap_e is not None else comp_cap_em
                    self._sync_vault_sweep_ratio_for_write(eq_e + self._cached_settled_disbursed_usd)
                    self._profit_vault.record_realized_close(
                        trade_id=t_id,
                        symbol=sym_e,
                        broker_id=brk_e,
                        realized_net_usd=pnl_e,
                        occurred_at=ts,
                        session_date=sdate_e,
                        total_equity_usd=eq_e,
                        initial_capital_usd=eff_cap_e,
                    )
                self.sync_session_profit_to_vault(now=ts)
            except Exception as exc_vsync:
                with self._lock:
                    self._last_vault_sync_error = type(exc_vsync).__name__
                logger.warning("emergency_close_all post-lock vault sync deferred: %s", type(exc_vsync).__name__)
        if close_errors:
            raise close_errors[0]
        snap = self.status_snapshot(now=ts)
        snap["closed_tickets"] = closed_tickets
        return assert_safe_ai_catalog_payload(snap)

    def rearm_and_unlock(
        self,
        *,
        owner_request_id: str,
        reason: str,
        recovery_token: str | None = None,
        unlock_recovery_token: str | None = None,
        new_peak_equity: Decimal | None = None,
        owner_verifier: Any | None = None,
        fence_request: Any | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = self._now(now)
        with self._lock:
            verifier = owner_verifier or self._owner_verifier
            if verifier is None:
                raise ContractError("OWNER_RECOVERY_VERIFIER_REQUIRED: rearm_and_unlock requires an OwnerRecoveryVerifier")
            if new_peak_equity is not None:
                if hasattr(verifier, "verify_and_consume") and fence_request is None:
                    if not isinstance(recovery_token, str) or not recovery_token.strip():
                        raise ContractError("OWNER_RECOVERY_TOKEN_REQUIRED: single-use token required to re-arm drawdown")
                    verifier.verify_and_consume(
                        recovery_token,
                        expected_scope="REARM_DRAWDOWN",
                        target_ref=self._router._drawdown_scope_id,
                        owner_request_id=owner_request_id,
                        now=ts,
                    )
                    self._router.rearm_drawdown(
                        new_peak_equity=new_peak_equity,
                        owner_verifier=lambda _req, _now: True,
                        owner_request_id=owner_request_id,
                        fence_request=fence_request,
                        now=ts,
                    )
                else:
                    self._router.rearm_drawdown(
                        new_peak_equity=new_peak_equity,
                        owner_verifier=verifier,
                        owner_request_id=owner_request_id,
                        fence_request=fence_request,
                        now=ts,
                    )
                eq_unl = self._router.barbell.total_equity(self._router.equities())
                in_rec_unl = bool(self._principal_surplus_metrics(eq_unl)["in_recovery_mode"])
                if unlock_recovery_token is not None:
                    self._quota.unlock_session(
                        owner_request_id=f"{owner_request_id}-q",
                        reason=reason,
                        recovery_verifier=verifier,
                        recovery_token=unlock_recovery_token,
                        now=ts,
                        in_recovery_mode=in_rec_unl,
                    )
            else:
                eq_unl = self._router.barbell.total_equity(self._router.equities())
                in_rec_unl = bool(self._principal_surplus_metrics(eq_unl)["in_recovery_mode"])
                self._quota.unlock_session(
                    owner_request_id=owner_request_id,
                    reason=reason,
                    recovery_verifier=verifier,
                    recovery_token=recovery_token,
                    now=ts,
                    in_recovery_mode=in_rec_unl,
                )
            self._governance_mode = GOVERNANCE_ACTIVE
            self._governance_reason = f"Re-armed & unlocked ({owner_request_id})"
        return self.status_snapshot(now=ts)

    def advance_recovery_session(
        self,
        *,
        reason: str = "Owner recovery leg advance",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Advance to a fresh recovery leg (#leg2+) while below starting principal, capping giveback at <=30%."""
        ts = self._now(now)
        v_snap_adv = self._read_vault_snapshot_outside_lock()
        with self._lock:
            equities = self._router.equities()
            total_eq = self._router.barbell.total_equity(equities)
            ps = self._principal_surplus_metrics(total_eq, v_snap=v_snap_adv)
            if ps["capital_status"] != CAPITAL_STATUS_RECOVERY_MODE:
                raise ContractError(
                    f"Recovery session advance is only permitted in RECOVERY_MODE "
                    f"(current capital_status={ps['capital_status']})"
                )
            leg_snap = self._quota.advance_recovery_leg(
                reason=reason,
                in_recovery_mode=True,
                now=ts,
            )
            self._recent_actions.appendleft({
                "observed_at": _iso(ts),
                "kind": "ADVANCE_RECOVERY_SESSION",
                "action": "ADVANCE_RECOVERY_SESSION",
                "symbol": None,
                "reason": str(reason)[:200],
                "detail": (
                    f"Advanced recovery leg to {leg_snap['session_date']} "
                    f"(max_loss_cap=${leg_snap['max_daily_loss_usd']})"
                ),
            })
        return self.status_snapshot(now=ts)

    def set_session_cadence(
        self,
        cadence: str,
        *,
        reason: str = "Owner cadence update",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Update session rollover cadence (AUTO, REGIONAL_RECOVERY / REGIONAL_8H, or DAILY_NY)."""
        ts = self._now(now)
        with self._lock:
            self._quota.set_session_cadence(cadence, now=ts)
            eff_cad = self._quota.session_cadence
            self._recent_actions.appendleft({
                "observed_at": _iso(ts),
                "kind": "SET_SESSION_CADENCE",
                "action": "SET_SESSION_CADENCE",
                "symbol": None,
                "reason": str(reason)[:200],
                "detail": f"Session cadence set to {eff_cad} ({reason})",
            })
        return self.status_snapshot(now=ts)

    @staticmethod
    def _is_synthetic_sync_trade(trade_id: str | None, symbol: str | None) -> bool:
        tid = str(trade_id or "").strip()
        sym = str(symbol or "").strip()
        return (not sym) or tid.startswith("SESSION_SYNC_") or sym == "SESSION_BASKET"

    @staticmethod
    def _entry_matches_active_session(entry_skey: str, active_sdate: str, occurred_utc: str) -> bool:
        if not active_sdate:
            return False
        if entry_skey == active_sdate:
            return True
        if active_sdate.endswith("-ASIA") and len(active_sdate) == 15 and entry_skey == active_sdate[:-5]:
            try:
                anchor_dt = datetime.fromisoformat(f"{active_sdate[:-5]}T00:00:00+00:00")
                occ_dt = datetime.fromisoformat(occurred_utc.replace("Z", "+00:00"))
                return (anchor_dt - timedelta(hours=2)) <= occ_dt < (anchor_dt + timedelta(hours=7))
            except ValueError:
                return False
        return False

    @staticmethod
    def _aggregate_pnl_by_market(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, Any]] = {}
        for e in entries:
            sym = str(e["symbol"])
            pnl = Decimal(str(e["realized_pnl_usd"]))
            occ_utc = str(e["occurred_at_utc"])
            occ_pac = str(e["occurred_at_pacific"])
            sess_lbl = str(e["session_label"])
            b = buckets.get(sym)
            if b is None:
                buckets[sym] = {
                    "symbol": sym,
                    "pnl_dec": pnl,
                    "trade_count": 1,
                    "win_count": 1 if pnl > Decimal("0") else 0,
                    "loss_count": 1 if pnl < Decimal("0") else 0,
                    "last_occurred_at_utc": occ_utc,
                    "last_occurred_at_pacific": occ_pac,
                    "last_session_label": sess_lbl,
                }
            else:
                b["pnl_dec"] += pnl
                b["trade_count"] += 1
                if pnl > Decimal("0"):
                    b["win_count"] += 1
                elif pnl < Decimal("0"):
                    b["loss_count"] += 1
                if occ_utc > str(b["last_occurred_at_utc"]):
                    b["last_occurred_at_utc"] = occ_utc
                    b["last_occurred_at_pacific"] = occ_pac
                    b["last_session_label"] = sess_lbl
        return [
            {
                "symbol": str(item["symbol"]),
                "realized_pnl_usd": decimal_text(item["pnl_dec"]),
                "trade_count": int(item["trade_count"]),
                "win_count": int(item["win_count"]),
                "loss_count": int(item["loss_count"]),
                "last_occurred_at_utc": str(item["last_occurred_at_utc"]),
                "last_occurred_at_pacific": str(item["last_occurred_at_pacific"]),
                "last_session_label": str(item["last_session_label"]),
            }
            for item in sorted(
                buckets.values(),
                key=lambda x: (-Decimal(x["pnl_dec"]), str(x["symbol"])),
            )
        ]

    @staticmethod
    def _aggregate_pnl_by_broker(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, Any]] = {}
        for e in entries:
            brk = str(e["broker_id"])
            brk_lbl = str(e.get("broker_label") or friendly_broker_label(brk))
            pnl = Decimal(str(e["realized_pnl_usd"]))
            occ_utc = str(e["occurred_at_utc"])
            occ_pac = str(e["occurred_at_pacific"])
            sess_lbl = str(e["session_label"])
            b = buckets.get(brk)
            if b is None:
                buckets[brk] = {
                    "broker_id": brk,
                    "broker_label": brk_lbl,
                    "pnl_dec": pnl,
                    "trade_count": 1,
                    "win_count": 1 if pnl > Decimal("0") else 0,
                    "loss_count": 1 if pnl < Decimal("0") else 0,
                    "last_occurred_at_utc": occ_utc,
                    "last_occurred_at_pacific": occ_pac,
                    "last_session_label": sess_lbl,
                }
            else:
                b["pnl_dec"] += pnl
                b["trade_count"] += 1
                if pnl > Decimal("0"):
                    b["win_count"] += 1
                elif pnl < Decimal("0"):
                    b["loss_count"] += 1
                if occ_utc > str(b["last_occurred_at_utc"]):
                    b["last_occurred_at_utc"] = occ_utc
                    b["last_occurred_at_pacific"] = occ_pac
                    b["last_session_label"] = sess_lbl
        return [
            {
                "broker_id": str(item["broker_id"]),
                "broker_label": str(item["broker_label"]),
                "realized_pnl_usd": decimal_text(item["pnl_dec"]),
                "trade_count": int(item["trade_count"]),
                "win_count": int(item["win_count"]),
                "loss_count": int(item["loss_count"]),
                "last_occurred_at_utc": str(item["last_occurred_at_utc"]),
                "last_occurred_at_pacific": str(item["last_occurred_at_pacific"]),
                "last_session_label": str(item["last_session_label"]),
            }
            for item in sorted(
                buckets.values(),
                key=lambda x: (-Decimal(x["pnl_dec"]), str(x["broker_id"])),
            )
        ]

    @staticmethod
    def _fmt_signed_usd(raw_dec_str: str) -> str:
        val = Decimal(str(raw_dec_str))
        txt = decimal_text(abs(val))
        if val > Decimal("0"):
            return f"+${txt}"
        if val < Decimal("0"):
            return f"-${txt}"
        return f"${txt}"

    def _build_provenance_and_live_status_unlocked(
        self,
        *,
        quota_closed_rows: Sequence[Mapping[str, Any]],
        v_snap: Mapping[str, Any],
        sdate_curr: str,
        quota_snap: Mapping[str, Any],
        open_positions_list: Sequence[Mapping[str, Any]],
        locked_for_session: bool,
    ) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
        # 1. Live Trading Status Banner
        n_open = len(open_positions_list)
        open_syms = list(
            dict.fromkeys(str(p.get("symbol")) for p in open_positions_list if p.get("symbol"))
        )
        dq_status = str(quota_snap.get("status", ""))
        if n_open > 0 and self._governance_mode == GOVERNANCE_ACTIVE:
            state_code = "TRADING_NOW_OPEN_POSITIONS"
            headline = (
                f"TRADING NOW \u2014 {n_open} OPEN POSITION"
                f"{'S' if n_open != 1 else ''}: {', '.join(open_syms)}"
            )
            is_trading = True
        elif locked_for_session or dq_status in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED):
            state_code = "PAUSED_RESEARCH_RESPITE"
            headline = "PAUSED \u2014 RESEARCH RESPITE (PROFIT LOCKED)"
            is_trading = False
        elif dq_status == QUOTA_STATUS_LOSS_TRIPPED:
            state_code = "PAUSED_SAFETY_LOCK"
            headline = "PAUSED \u2014 SAFETY LOCK"
            is_trading = False
        elif self._governance_mode != GOVERNANCE_ACTIVE:
            state_code = "STOPPED_OR_PAUSED"
            headline = f"PAUSED \u2014 {self._governance_mode}"
            is_trading = False
        else:
            state_code = "ACTIVE_SCANNING_MARKETS"
            headline = "ACTIVE \u2014 SCANNING MARKETS (0 OPEN TRADES)"
            is_trading = True

        live_trading_status: dict[str, Any] = {
            "state_code": state_code,
            "headline": headline,
            "is_currently_trading": is_trading,
            "has_open_positions": n_open > 0,
            "open_positions_count": n_open,
            "open_symbols": open_syms,
        }

        # 2. Merge real closed trades from quota events + profit_vault trade_sweeps (0 synthetic rows)
        seen_ids: set[str] = set()
        vault_broker_by_tid: dict[str, str] = {}
        for sw_map in (v_snap.get("trade_sweeps") or []):
            if isinstance(sw_map, Mapping) and sw_map.get("trade_id") and sw_map.get("broker_id"):
                vault_broker_by_tid[str(sw_map["trade_id"])] = str(sw_map["broker_id"])

        merged_closed: list[dict[str, Any]] = []
        for q_row in quota_closed_rows:
            sym = q_row.get("symbol")
            tid = q_row.get("trade_id")
            if self._is_synthetic_sync_trade(tid, sym):
                continue
            tid_s = str(tid or f"qt-{q_row.get('seq', 0)}")
            if tid_s in seen_ids:
                continue
            seen_ids.add(tid_s)
            occ_utc = str(q_row["occurred_at_utc"])
            skey_s = str(
                q_row.get("session_key")
                or session_date_for(datetime.fromisoformat(occ_utc.replace("Z", "+00:00")))
            )
            raw_brk = q_row.get("broker_id") or vault_broker_by_tid.get(tid_s) or "DUAL_SHIELD"
            brk_s = str(raw_brk)
            merged_closed.append({
                "trade_id": tid_s,
                "symbol": str(sym),
                "broker_id": brk_s,
                "broker_label": friendly_broker_label(brk_s),
                "realized_pnl_usd": str(q_row["realized_pnl_usd"]),
                "occurred_at_utc": occ_utc,
                "occurred_at_pacific": str(q_row.get("occurred_at_pacific") or format_pacific_timestamp(occ_utc)),
                "session_label": str(q_row.get("session_label") or forex_session_label_for_utc(occ_utc)),
                "session_key": skey_s,
            })

        for sw in (v_snap.get("trade_sweeps") or []):
            if not isinstance(sw, Mapping):
                continue
            tid_sw = str(sw.get("trade_id") or "").strip()
            sym_sw = str(sw.get("symbol") or "").strip()
            if self._is_synthetic_sync_trade(tid_sw, sym_sw) or not tid_sw:
                continue
            if tid_sw in seen_ids:
                continue
            seen_ids.add(tid_sw)
            occ_utc = str(sw["occurred_at"])
            raw_sdate = sw.get("session_date")
            if raw_sdate:
                skey_sw = str(raw_sdate)
            else:
                try:
                    skey_sw = session_date_for(datetime.fromisoformat(occ_utc.replace("Z", "+00:00")))
                except ValueError:
                    skey_sw = occ_utc[:10]
            brk_sw = str(sw.get("broker_id") or "DUAL_SHIELD")
            merged_closed.append({
                "trade_id": tid_sw,
                "symbol": sym_sw,
                "broker_id": brk_sw,
                "broker_label": str(sw.get("broker_label") or friendly_broker_label(brk_sw)),
                "realized_pnl_usd": str(sw["realized_net_usd"]),
                "occurred_at_utc": occ_utc,
                "occurred_at_pacific": str(sw.get("occurred_at_pacific") or format_pacific_timestamp(occ_utc)),
                "session_label": str(sw.get("session_label") or forex_session_label_for_utc(occ_utc)),
                "session_key": skey_sw,
            })

        merged_closed.sort(key=lambda item: (str(item["occurred_at_utc"]), str(item["trade_id"])), reverse=True)
        entries_50 = merged_closed[:50]

        session_entries = [
            e
            for e in merged_closed
            if self._entry_matches_active_session(str(e["session_key"]), sdate_curr, str(e["occurred_at_utc"]))
        ]
        session_by_market = self._aggregate_pnl_by_market(session_entries)
        lifetime_by_market = self._aggregate_pnl_by_market(merged_closed)
        session_by_broker = self._aggregate_pnl_by_broker(session_entries)
        lifetime_by_broker = self._aggregate_pnl_by_broker(merged_closed)

        if session_entries:
            mkt_parts = [
                f"{m['symbol']} ({self._fmt_signed_usd(m['realized_pnl_usd'])})"
                for m in session_by_market[:6]
            ]
            brk_parts = [
                f"{b['broker_label']} ({self._fmt_signed_usd(b['realized_pnl_usd'])})"
                for b in session_by_broker[:3]
            ]
            latest_s = session_entries[0]
            summary_str = (
                f"{' \u00b7 '.join(mkt_parts)} \u00b7 {' / '.join(brk_parts)} \u00b7 "
                f"{latest_s['session_label']} \u00b7 "
                f"{latest_s['occurred_at_pacific']} ({latest_s['occurred_at_utc']})"
            )[:500]
        else:
            summary_str = "No closed trades in current session yet"

        realized_pnl_ledger: dict[str, Any] = {
            "entries": entries_50,
            "session_by_market": session_by_market,
            "lifetime_by_market": lifetime_by_market,
            "session_by_broker": session_by_broker,
            "lifetime_by_broker": lifetime_by_broker,
            "session_provenance_summary": summary_str,
        }

        # 3. Last Real Trade (closed trade OR real executed open/add fill in _recent_actions; never synthetic)
        candidates: list[tuple[str, int, dict[str, Any]]] = []
        for ce in entries_50:
            candidates.append((
                str(ce["occurred_at_utc"]),
                2,
                {
                    "trade_id": str(ce["trade_id"]),
                    "symbol": str(ce["symbol"]),
                    "broker_id": str(ce["broker_id"]),
                    "broker_label": str(ce["broker_label"]),
                    "action": "CLOSE",
                    "realized_pnl_usd": str(ce["realized_pnl_usd"]),
                    "occurred_at_utc": str(ce["occurred_at_utc"]),
                    "occurred_at_pacific": str(ce["occurred_at_pacific"]),
                    "session_label": str(ce["session_label"]),
                },
            ))
        for act in self._recent_actions:
            if not isinstance(act, Mapping):
                continue
            tkt_a = act.get("ticket")
            sym_a = act.get("symbol")
            brk_a = act.get("executed_on")
            act_name = str(act.get("action") or "").strip()
            obs_a = str(act.get("observed_at") or "").strip()
            if (
                not tkt_a
                or not sym_a
                or not brk_a
                or not act_name
                or not obs_a
                or self._is_synthetic_sync_trade(str(tkt_a), str(sym_a))
                or str(tkt_a) in seen_ids
            ):
                continue
            brk_a_str = str(brk_a)
            candidates.append((
                obs_a,
                1,
                {
                    "trade_id": str(tkt_a),
                    "symbol": str(sym_a),
                    "broker_id": brk_a_str,
                    "broker_label": friendly_broker_label(brk_a_str),
                    "action": act_name,
                    "realized_pnl_usd": None,
                    "occurred_at_utc": obs_a,
                    "occurred_at_pacific": format_pacific_timestamp(obs_a),
                    "session_label": forex_session_label_for_utc(obs_a),
                },
            ))

        last_trade: dict[str, Any] | None = None
        if candidates:
            candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
            last_trade = candidates[0][2]

        return live_trading_status, last_trade, realized_pnl_ledger

    def status_snapshot(self, *, now: datetime | None = None) -> dict[str, Any]:
        ts = self._now(now)
        v_snap = self._read_vault_snapshot_outside_lock()
        raw_dial_snap = self._read_dial_snapshot_outside_lock()
        pending_disb = Decimal(str(v_snap.get("pending_disbursement_usd", "0") or "0"))
        with self._lock:
            eq_bundle_snap = self._router_equity_bundle_unlocked()
            equities = eq_bundle_snap["equities"]
            total_eq = eq_bundle_snap["total_eq"]
            online_total_eq_snap = eq_bundle_snap["online_total_eq"]
            offline_ids_snap = eq_bundle_snap["offline_brokers"]
            eff_dd_eq_snap = eq_bundle_snap["eff_dd_eq"]
            eff_dd_peak_snap = eq_bundle_snap["eff_dd_peak"]
            ps = self._principal_surplus_metrics(
                total_eq,
                v_snap=v_snap,
                equities=equities,
                offline_brokers=offline_ids_snap,
            )
            in_rec_snap = bool(ps["in_recovery_mode"])
            if hasattr(self._quota, "peek_snapshot"):
                quota_snap = self._quota.peek_snapshot(
                    now=ts,
                    starting_equity=total_eq if total_eq > 0 else None,
                    in_recovery_mode=in_rec_snap,
                )
            else:
                quota_snap = self._quota.snapshot(
                    now=ts,
                    starting_equity=total_eq if total_eq > 0 else None,
                )
            quota_closed_rows = (
                self._quota.recent_closed_trades(limit=200)
                if hasattr(self._quota, "recent_closed_trades")
                else []
            )
            self._last_quota_status = str(quota_snap.get("status", ""))
            self._last_consec_losses = max(0, int(quota_snap.get("consecutive_losses", 0) or 0))
            sdate_curr = str(quota_snap.get("session_date", ""))
        sess_vault_reserved = "0"
        if self._profit_vault is not None and v_snap:
            try:
                if sdate_curr and hasattr(self._profit_vault, "session_totals"):
                    sess_vault_reserved = str(
                        self._profit_vault.session_totals(sdate_curr).get("bank_sweep_usd", "0")
                    )
                else:
                    sess_vault_reserved = str(v_snap.get("bank_sweep_reserved_usd", "0"))
            except Exception as exc_st:
                logger.warning("profit vault session_totals skipped: %s", type(exc_st).__name__)
                sess_vault_reserved = "0"
        with self._lock:
            deployable_eq_val = (
                max(Decimal("0"), online_total_eq_snap - pending_disb)
                if (self._profit_vault is not None and v_snap)
                else online_total_eq_snap
            )
            online_eq_q_snap = online_total_eq_snap.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            offline_notice_snap = self._format_offline_broker_notice(offline_ids_snap, online_eq_q_snap)
            cad_mode = str(quota_snap.get("session_cadence", SESSION_CADENCE_AUTO))
            pinfo = session_period_info_for(ts, session_cadence=cad_mode, in_recovery_mode=in_rec_snap)
            dq_status = str(quota_snap.get("status", ""))
            locked_for_session = dq_status in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED)
            operating_mode_val = (
                FOCUS_MODE_RESEARCH_RESPITE
                if locked_for_session
                else OPERATING_MODE_ACTIVE_TRADING
            )
            open_positions_list = [dict(v) for v in self._open_position_meta.values()]
            live_trading_status, last_trade, realized_pnl_ledger = (
                self._build_provenance_and_live_status_unlocked(
                    quota_closed_rows=quota_closed_rows,
                    v_snap=v_snap,
                    sdate_curr=sdate_curr,
                    quota_snap=quota_snap,
                    open_positions_list=open_positions_list,
                    locked_for_session=locked_for_session,
                )
            )
            banked_session = {
                "schema": "cas-forex.banked-session/1",
                "accounting_basis": "INTERNAL_LEDGER_NOT_CONFIRMED_PAYOUT",
                "session_date": sdate_curr,
                "initial_capital_usd": decimal_text(ps["principal_usd"]),
                "current_total_equity_usd": decimal_text(ps["current_total_equity_usd"]),
                "net_surplus_usd": decimal_text(ps["net_surplus_usd"]),
                "net_surplus_pct": decimal_text(ps["net_surplus_pct"]),
                "deficit_to_principal_usd": decimal_text(ps["deficit_to_principal_usd"]),
                "capital_status": str(ps["capital_status"]),
                "vault_sweeps_paused_for_recovery": bool(ps["vault_sweeps_paused_for_recovery"]),
                "session_cadence": cad_mode,
                "active_region_window": str(pinfo["active_region_window"]),
                "active_session_leg": int(quota_snap.get("active_session_leg", 1)),
                "can_advance_recovery_session": bool(
                    ps["capital_status"] == CAPITAL_STATUS_RECOVERY_MODE and locked_for_session
                ),
                "banked_net_pnl_usd": str(quota_snap.get("realized_net_pnl_usd", "0")),
                "realized_pnl_pct": str(quota_snap.get("realized_pnl_pct", "0")),
                "peak_realized_pnl_usd": str(quota_snap.get("peak_realized_pnl_usd", "0")),
                "protected_profit_floor_usd": str(quota_snap.get("protected_profit_floor_usd", "0")),
                "ratchet_armed": bool(quota_snap.get("ratchet_armed", False)),
                "closed_trades": int(quota_snap.get("closed_trades", 0)),
                "win_count": int(quota_snap.get("win_count", 0)),
                "loss_count": int(quota_snap.get("loss_count", 0)),
                "vault_total_realized_usd": str(v_snap.get("total_realized_profit_usd", "0")),
                "vault_swept_50pct_usd": str(v_snap.get("bank_sweep_reserved_usd", "0")),
                "session_vault_reserved_50pct_usd": sess_vault_reserved,
                "vault_retained_50pct_usd": str(v_snap.get("retained_trading_usd", "0")),
                "confirmed_bank_payouts_usd": str(v_snap.get("confirmed_settled_disbursed_usd", "0")),
                "pending_unconfirmed_transfers_usd": str(v_snap.get("pending_or_unconfirmed_transfers_usd", "0")),
                "profits_locked_for_session": bool(locked_for_session),
                "operating_mode": operating_mode_val,
                "session_rollover_label": str(pinfo["session_rollover_label"]),
                "next_session_opens_utc": str(pinfo["next_session_opens_utc"]),
                "session_provenance_summary": str(realized_pnl_ledger["session_provenance_summary"]),
                "session_by_market": list(realized_pnl_ledger["session_by_market"]),
                "session_by_broker": list(realized_pnl_ledger["session_by_broker"]),
                "offline_brokers": list(offline_ids_snap),
                "offline_broker_notice": offline_notice_snap,
                "online_equity_usd": decimal_text(online_eq_q_snap),
                "equity_incomplete_brokers_offline": len(offline_ids_snap) > 0,
                "excluded_offline_demo_brokers": list(self._excluded_offline_demo_brokers),
                "demo_auto_replenish_enabled": bool(self._demo_auto_replenish_enabled),
                "demo_auto_replenish_floor_pct": f"{self._demo_auto_replenish_floor_pct:.2f}",
                "demo_baseline_reanchor_count": int(self._demo_baseline_reanchor_count),
                "last_demo_reanchored_at": self._last_demo_reanchored_at,
                "demo_reanchored_baseline_usd": (
                    decimal_text(self._demo_reanchored_baseline_usd)
                    if self._demo_reanchored_baseline_usd is not None
                    else None
                ),
            }
            cat_snap = self._registry.catalog_snapshot()
            payload = {
                "schema": "cas-forex.ai-trader/1",
                "human_role": "OVERSEER_ONLY",
                "governance_mode": self._governance_mode,
                "governance_reason": self._governance_reason,
                "effective_status": (
                    quota_snap["status"]
                    if quota_snap["status"] in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED, QUOTA_STATUS_LOSS_TRIPPED)
                    else self._governance_mode
                ),
                "respite_mode": quota_snap["status"] in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED),
                "operating_mode": operating_mode_val,
                "live_trading_status": live_trading_status,
                "last_trade": last_trade,
                "realized_pnl_ledger": realized_pnl_ledger,
                "banked_session": banked_session,
                "fast_tick_ms": int(self._fast_tick_ms),
                "cadence": self._last_cadence,
                "markets_evaluated": len(EXPANDED_MARKETS),
                "watchlist_markets": list(EXPANDED_MARKETS),
                "active_model_id": cat_snap["active_model_id"],
                "active_display_name": cat_snap["active_display_name"],
                "active_model_status": cat_snap["active_status"],
                "thinking_depth": cat_snap.get("thinking_depth", "AUTO"),
                "valid_thinking_depths": cat_snap.get("valid_thinking_depths", ["AUTO", "LOW", "MEDIUM", "HIGH"]),
                "last_effective_effort": self._last_effective_effort,
                "last_latency_ms": cat_snap.get("last_latency_ms"),
                "last_regime": self._last_regime,
                "last_pyramid_leg": self._last_pyramid_leg,
                "deployable_equity_usd": decimal_text(deployable_eq_val),
                "bank_sweep_reserved_usd": str(v_snap.get("bank_sweep_reserved_usd", "0")),
                "fast_scout_enabled": cat_snap["fast_scout_enabled"],
                "fast_scout_ready": cat_snap["fast_scout_ready"],
                "cycle_count": int(self._cycle_seq),
                "last_cycle_ms": int(self._last_cycle_ms),
                "last_action": self._last_action,
                "last_symbol": self._last_symbol,
                "last_reason": self._last_reason,
                "last_valve_score": self._last_valve_score,
                "veto_count": int(self._veto_count),
                "valve_controller": "tks_meta_valve_controller",
                "valve_parameters": int(self._valve_gate.controller.parameter_count),
                "valve_threshold": decimal_text(Decimal(f"{self._valve_gate.controller.threshold:.2f}")),
                "daily_quota": quota_snap,
                "risk_gear": self._resolve_risk_gear(
                    regime=self._last_regime,
                    total_eq=eff_dd_eq_snap,
                    peak_eq=eff_dd_peak_snap,
                    quota_snap=quota_snap,
                ),
                "open_positions": open_positions_list,
                "active_working_markets": sorted({
                    str(v.get("symbol"))
                    for v in self._open_position_meta.values()
                    if v.get("symbol")
                }),
                "recent_actions": list(self._recent_actions),
                "observed_at": _iso(ts),
            }
            open_vals = list(self._open_position_meta.values())
            in_respite_snap = quota_snap["status"] in (QUOTA_STATUS_LOCKED, QUOTA_STATUS_PROFIT_FLOOR_LOCKED)
            if in_respite_snap:
                top_obs = self._top_watch_symbol or self._last_evaluated_symbol
                focus_sym = str(top_obs or EXPANDED_MARKETS[0])
                focus_status = (
                    f"RESEARCH_RESPITE: Profits Banked ({quota_snap['realized_net_pnl_usd']} USD · "
                    f"Floor {quota_snap['protected_profit_floor_usd']} USD) · Observing {top_obs or '20 MARKETS'}"
                )
            elif open_vals:
                first_pos = open_vals[0]
                focus_sym = str(first_pos.get("symbol") or "NAS100")
                focus_side = str(first_pos.get("side") or "BUY")
                focus_stage = str(first_pos.get("protection_stage") or "INITIAL_SL")
                focus_status = f"IN TRADE: {focus_sym} ({focus_side} · {focus_stage})"
            elif self._last_symbol is not None and self._last_action not in ("WAIT", "VETOED", FOCUS_MODE_RESEARCH_RESPITE):
                focus_sym = str(self._last_symbol)
                focus_status = f"AI EXECUTING: {focus_sym} ({self._last_action})"
            elif self._last_evaluated_symbol is not None:
                focus_sym = str(self._last_evaluated_symbol)
                reg_lbl = str(self._last_evaluated_regime or self._last_regime or "SCANNING")
                focus_status = f"AI EVALUATING: {focus_sym} ({reg_lbl})"
            else:
                focus_sym = str(self._top_watch_symbol or EXPANDED_MARKETS[0])
                focus_status = f"SCANNING {len(EXPANDED_MARKETS)} MARKETS · Top Watch: {focus_sym}"
            self._current_focus_status = focus_status
            macro_radar_snap = getattr(self, "_macro_radar", None)
            if macro_radar_snap is not None:
                payload["macro_radar"] = macro_radar_snap.compact_summary(now=ts)
            payload["telegram_alerts"] = (
                self._telegram_notifier.snapshot()
                if self._telegram_notifier is not None
                else {**_DEFAULT_TELEGRAM_STANDBY_SNAPSHOT, "recent_alerts": []}
            )
            payload["current_focus_symbol"] = focus_sym
            payload["current_focus_status"] = focus_status
            payload["market_sessions"] = compute_market_sessions_status(
                ts,
                mt5_tick_fresh=bool(self._cycle_seq > 0 and self._last_cadence.endswith("FAST_TICK")),
            )
            if raw_dial_snap is not None:
                payload["aggression_dial"] = self._resolve_master_dial_summary_unlocked(
                    regime=self._last_regime,
                    total_eq=online_total_eq_snap if online_total_eq_snap > Decimal("0") else total_eq,
                    peak_eq=eff_dd_peak_snap,
                    quota_snap=quota_snap,
                    raw_dial=raw_dial_snap,
                    dd_curr_eq=eff_dd_eq_snap,
                )
            return assert_safe_ai_catalog_payload(payload)
