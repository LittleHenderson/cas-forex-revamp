"""Phase 1 Read-Only Kalshi & Polymarket Macro Weather Radar for CAS Forex Revamp.

Strictly read-only (HTTP GET only, zero trading keys, zero wallet credentials,
zero order placement). Reads public macroeconomic crowd probabilities from
Kalshi (CFTC-regulated economic series: Fed rate decisions, CPI/Core CPI,
Nonfarm Payrolls, Unemployment, GDP) and Polymarket Gamma public markets
(filtered strictly to macro/central-bank/tariff/recession events).

Provides three deterministic macro-weather signals for Forex, Gold & US Indexes:
1. Surprise Shock Detection: flags >=10.00% (STORM -> Safe 0.20% advisory) or
   >=15.00% (SEVERE_STORM -> pause new entries advisory) probability swings
   within a rolling 15-minute window.
2. Event Uncertainty / Coin-Flip Detection: flags near-50/50 split macro odds
   (42%..58%) where whipsaw risk is elevated vs strong consensus (>=80%/<=20%).
3. Big-Picture Macro Direction Bias: computes plain BULLISH_USD / BEARISH_USD /
   NEUTRAL and RISK_ON / RISK_OFF / NEUTRAL context for AI Discretion & Explainer.

Starts safely in SHADOW mode (observe-only telemetry, never altering trades
until the owner explicitly switches enforcement_mode to ACTIVE_GUARD).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import os
from pathlib import Path
import re
import ssl
from threading import RLock
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from cas_forex_revamp.contracts import ContractError
from cas_forex_revamp.contracts.primitives import integer
from cas_forex_revamp.venue.live_market_stream import (
    build_pinned_public_opener,
    validate_pinned_public_feed_url,
)

MACRO_RADAR_SCHEMA = "cas-forex.macro-weather-radar/1"
MAX_RADAR_WIRE_BYTES = 786_432  # 768 KiB strict per-request wire cap
DEFAULT_SHOCK_WINDOW_SECONDS = 900  # 15 minutes
DEFAULT_SHOCK_THRESHOLD_PCT = Decimal("10.00")
DEFAULT_SEVERE_SHOCK_THRESHOLD_PCT = Decimal("15.00")
DEFAULT_STALE_AFTER_SECONDS = 600  # 10 minutes
DEFAULT_REFRESH_INTERVAL_SECONDS = 60
DEFAULT_AI_USAGE_ACTIVE_WINDOW_SECONDS = 45
VALID_AI_USAGE_KINDS: frozenset[str] = frozenset(
    {
        "MARKET_SCAN_WEATHER",
        "TRADE_PROPOSAL_CHECK",
        "AI_MODEL_ANALYSIS",
        "DIAL_RISK_GUARD",
        "VOICE_EXPLAINER",
    }
)
MAX_TRACKED_CONTRACTS = 128
MAX_HISTORY_POINTS_PER_CONTRACT = 64
MAX_SURFACED_CONTRACTS = 12

ENFORCEMENT_MODE_SHADOW = "SHADOW"
ENFORCEMENT_MODE_ACTIVE_GUARD = "ACTIVE_GUARD"
VALID_ENFORCEMENT_MODES: frozenset[str] = frozenset(
    {ENFORCEMENT_MODE_SHADOW, ENFORCEMENT_MODE_ACTIVE_GUARD}
)

WEATHER_CLEAR = "CLEAR"
WEATHER_WATCH = "WATCH"
WEATHER_STORM = "STORM"
WEATHER_SEVERE_STORM = "SEVERE_STORM"

ADVISORY_NORMAL = "NORMAL"
ADVISORY_CAUTIOUS_SIZE = "CAUTIOUS_SIZE"
ADVISORY_DIAL_SAFE_020 = "DIAL_SAFE_020"
ADVISORY_PAUSE_NEW_ENTRIES = "PAUSE_NEW_ENTRIES"

UNCERTAINTY_CALM = "CALM"
UNCERTAINTY_ELEVATED = "ELEVATED"
UNCERTAINTY_COIN_FLIP = "COIN_FLIP"

BIAS_BULLISH_USD = "BULLISH_USD"
BIAS_BEARISH_USD = "BEARISH_USD"
BIAS_NEUTRAL = "NEUTRAL"

SENTIMENT_RISK_ON = "RISK_ON"
SENTIMENT_RISK_OFF = "RISK_OFF"
SENTIMENT_NEUTRAL = "NEUTRAL"

ALLOWED_MACRO_RADAR_HOSTS: frozenset[str] = frozenset(
    {
        "api.elections.kalshi.com",
        "external-api.kalshi.com",
        "gamma-api.polymarket.com",
    }
)
ALLOWED_MACRO_RADAR_PATHS: Mapping[str, frozenset[str]] = {
    "api.elections.kalshi.com": frozenset({"/trade-api/v2/markets"}),
    "external-api.kalshi.com": frozenset({"/trade-api/v2/markets"}),
    "gamma-api.polymarket.com": frozenset({"/markets"}),
}

# Curated read-only Kalshi economic series directly affecting USD, XAUUSD, and US indices
DEFAULT_KALSHI_MACRO_SERIES: tuple[tuple[str, str], ...] = (
    ("KXFEDDECISION", "FED_RATE"),
    ("KXRATECUT", "FED_RATE"),
    ("KXCPI", "INFLATION_CPI"),
    ("KXPAYROLLS", "JOBS_NFP"),
    ("KXGDP", "GDP_GROWTH"),
    ("KXU3", "JOBS_NFP"),
)

_MACRO_KEYWORDS_BY_CATEGORY: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("FED_RATE", ("federal reserve", "fed ", "fomc", "interest rate", "rate cut", "rate hike", "fed funds", "powell", "ecb", "bank of england", "bank of japan")),
    ("INFLATION_CPI", ("cpi", "inflation", "pce", "consumer price")),
    ("JOBS_NFP", ("payroll", "unemployment", "jobs report", "nonfarm", "labor market")),
    ("GDP_GROWTH", ("gdp", "economic growth")),
    ("RECESSION", ("recession", "stagflation", "default", "debt ceiling", "government shutdown")),
    ("TARIFFS_TRADE", ("tariff", "trade war", "sanction", "embargo")),
    ("MACRO_SHOCK", ("oil price", "crude oil", "gold price", "s&p 500", "nasdaq", "treasury yield", "dollar index")),
)

_HAWKISH_USD_TOKENS: tuple[str, ...] = (
    "hike",
    "raise",
    "increase interest",
    "above",
    "higher",
    "no cut",
    "hold rates",
    "tariff",
    "hot cpi",
)
_DOVISH_USD_TOKENS: tuple[str, ...] = (
    "cut",
    "decrease interest",
    "lower interest",
    "recession",
    "unemployment",
    "shutdown",
    "default",
)
_RISK_OFF_TOKENS: tuple[str, ...] = (
    "recession",
    "tariff",
    "trade war",
    "shutdown",
    "default",
    "sanction",
    "war",
    "crisis",
)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _iso_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _clean_text(raw: Any, max_len: int = 140) -> str:
    txt = _CTRL_RE.sub(" ", str(raw or "")).replace("**", "").strip()
    txt = " ".join(txt.split())
    return txt[:max_len]


def _q2(val: Decimal) -> str:
    return format(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP), "f")


def _q4(val: Decimal) -> str:
    return format(val.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP), "f")


def _parse_prob_decimal(raw: Any, *, allow_cents_int: bool = False) -> Decimal | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int) and allow_cents_int:
        if 0 <= raw <= 100:
            return (Decimal(raw) / Decimal("100")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
        return None
    txt = str(raw).strip()
    if not txt:
        return None
    try:
        dec = Decimal(txt)
    except (InvalidOperation, ValueError, TypeError):
        return None
    if not dec.is_finite():
        return None
    if allow_cents_int and Decimal("1") < dec <= Decimal("100"):
        dec = dec / Decimal("100")
    if Decimal("0") <= dec <= Decimal("1"):
        return dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    return None


def _parse_optional_nonneg_decimal(raw: Any) -> Decimal | None:
    if raw is None or isinstance(raw, bool):
        return None
    txt = str(raw).strip()
    if not txt:
        return None
    try:
        dec = Decimal(txt)
    except (InvalidOperation, ValueError, TypeError):
        return None
    if not dec.is_finite() or dec < Decimal("0"):
        return None
    return dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def validate_macro_radar_url(url: str) -> str:
    """Strictly pin Macro Weather Radar URLs to read-only Kalshi and Polymarket public endpoints."""
    return validate_pinned_public_feed_url(
        url,
        label="macro_radar_url",
        allowed_hosts=ALLOWED_MACRO_RADAR_HOSTS,
        allowed_paths_override=ALLOWED_MACRO_RADAR_PATHS,
    )


def _https_get_macro_radar(
    url: str,
    *,
    timeout_seconds: float = 8.0,
    max_bytes: int = MAX_RADAR_WIRE_BYTES,
    retries: int = 1,
) -> bytes:
    validated_url = validate_macro_radar_url(url)
    parsed = urllib.parse.urlsplit(validated_url)
    opener = build_pinned_public_opener(error_cls=ContractError)
    req = urllib.request.Request(
        validated_url,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": "CAS-Forex-MacroWeatherRadar/1.0",
        },
    )
    max_attempts = max(0, int(retries)) + 1
    for attempt in range(max_attempts):
        try:
            with opener.open(req, timeout=timeout_seconds) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise ContractError(f"Macro radar unexpected HTTP {status} from {parsed.hostname}")
                chunks: list[bytes] = []
                total = 0
                while True:
                    block = resp.read(32_768)
                    if not block:
                        break
                    total += len(block)
                    if total > max_bytes:
                        raise ContractError(f"Macro radar response exceeded {max_bytes} bytes")
                    chunks.append(block)
                body = b"".join(chunks)
                if not body:
                    raise ContractError(f"Empty macro radar body from {parsed.hostname}")
                return body
        except ContractError:
            raise
        except urllib.error.HTTPError as exc:
            raise ContractError(f"Macro radar HTTP {exc.code} from {parsed.hostname}") from exc
        except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as exc:
            if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ContractError):
                raise exc.reason from exc
            if attempt + 1 >= max_attempts:
                reason = exc.reason if isinstance(exc, urllib.error.URLError) else type(exc).__name__
                raise ContractError(f"Macro radar HTTPS error for {parsed.hostname}: {reason}") from exc
            time.sleep(0.15 * (2 ** attempt))
    raise ContractError(f"Macro radar HTTPS error for {parsed.hostname}: exhausted retries")


def _classify_macro_category(title: str) -> str | None:
    low = f" {title.lower()} "
    for cat, kws in _MACRO_KEYWORDS_BY_CATEGORY:
        for kw in kws:
            if kw in low:
                return cat
    return None


def _is_zero_bps_hold(low_title: str) -> bool:
    return any(tok in low_title for tok in ("by 0bps", "by 0 bps", "no change", "unchanged", "hold rates"))


def _is_risk_off_title(title: str) -> bool:
    low = title.lower()
    if _is_zero_bps_hold(low):
        return False
    return any(tok in low for tok in _RISK_OFF_TOKENS)


def _classify_usd_direction_effect(category: str, title: str) -> str:
    """Infer whether YES on this contract is hawkish (+USD), dovish (-USD), or neutral."""
    low = title.lower()
    if category == "FED_RATE":
        if _is_zero_bps_hold(low):
            return "NEUTRAL"
        if any(tok in low for tok in ("decrease", "cut", "lower")):
            return "DOVISH_USD"
        if any(tok in low for tok in ("hike", "raise", "increase", "above", "no cut")):
            return "HAWKISH_USD"
    if category == "INFLATION_CPI":
        if any(tok in low for tok in ("more than", "above", "rise", "exceed", "higher")):
            return "HAWKISH_USD"
        if any(tok in low for tok in ("below", "less than", "fall", "drop")):
            return "DOVISH_USD"
    if category == "JOBS_NFP":
        if "unemployment" in low:
            if any(tok in low for tok in ("above", "more than", "higher", "rise")):
                return "DOVISH_USD"
            return "HAWKISH_USD"
        if any(tok in low for tok in ("above", "more than", "higher")):
            return "HAWKISH_USD"
        return "DOVISH_USD"
    if category == "GDP_GROWTH":
        if any(tok in low for tok in ("above", "more than", "increase", "higher")):
            return "HAWKISH_USD"
        return "DOVISH_USD"
    if category == "RECESSION":
        return "DOVISH_USD"
    if category == "TARIFFS_TRADE":
        return "HAWKISH_USD"
    if any(tok in low for tok in _DOVISH_USD_TOKENS):
        return "DOVISH_USD"
    if any(tok in low for tok in _HAWKISH_USD_TOKENS):
        return "HAWKISH_USD"
    return "NEUTRAL"


@dataclass(frozen=True, slots=True)
class MacroContractQuote:
    source: str  # "KALSHI" or "POLYMARKET"
    contract_id: str
    category: str
    title: str
    yes_prob: Decimal  # 0.0000..1.0000
    spread: Decimal | None
    volume_usd: Decimal | None
    usd_effect: str  # "HAWKISH_USD" | "DOVISH_USD" | "NEUTRAL"
    observed_at: str
    close_time: str | None = None


class MacroWeatherRadar:
    """Thread-safe read-only Kalshi & Polymarket macro weather radar with shadow-mode telemetry."""

    def __init__(
        self,
        *,
        kalshi_series: Sequence[tuple[str, str]] = DEFAULT_KALSHI_MACRO_SERIES,
        kalshi_base_host: str = "api.elections.kalshi.com",
        polymarket_enabled: bool = True,
        kalshi_enabled: bool = True,
        enforcement_mode: str = ENFORCEMENT_MODE_SHADOW,
        enabled: bool = True,
        shock_window_seconds: int = DEFAULT_SHOCK_WINDOW_SECONDS,
        shock_threshold_pct: Decimal = DEFAULT_SHOCK_THRESHOLD_PCT,
        severe_shock_threshold_pct: Decimal = DEFAULT_SEVERE_SHOCK_THRESHOLD_PCT,
        stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
        active_usage_window_seconds: int = DEFAULT_AI_USAGE_ACTIVE_WINDOW_SECONDS,
        timeout_seconds: float = 8.0,
        max_wire_bytes: int = MAX_RADAR_WIRE_BYTES,
        transport: Callable[[str, float, int], bytes] | None = None,
        clock: Callable[[], datetime] | None = None,
        state_path: str | Path | None = None,
    ) -> None:
        clean_host = str(kalshi_base_host or "").strip().lower()
        if clean_host not in ("api.elections.kalshi.com", "external-api.kalshi.com"):
            raise ContractError(f"Unsupported Kalshi host {kalshi_base_host!r}")
        norm_mode = str(enforcement_mode or ENFORCEMENT_MODE_SHADOW).strip().upper()
        if norm_mode not in VALID_ENFORCEMENT_MODES:
            raise ContractError(f"Invalid enforcement_mode {enforcement_mode!r}")
        self._kalshi_host = clean_host
        self._kalshi_series = tuple((str(s).strip().upper(), str(c).strip().upper()) for s, c in kalshi_series)
        self._kalshi_enabled = bool(kalshi_enabled)
        self._polymarket_enabled = bool(polymarket_enabled)
        self._enforcement_mode = norm_mode
        self._enabled = bool(enabled)
        self._shock_window_seconds = integer(shock_window_seconds, "shock_window_seconds", minimum=60)
        self._shock_threshold_pct = Decimal(str(shock_threshold_pct)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        self._severe_shock_threshold_pct = max(
            self._shock_threshold_pct,
            Decimal(str(severe_shock_threshold_pct)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP),
        )
        self._stale_after_seconds = integer(stale_after_seconds, "stale_after_seconds", minimum=30)
        self._active_usage_window_seconds = integer(
            active_usage_window_seconds, "active_usage_window_seconds", minimum=5
        )
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._max_wire_bytes = integer(max_wire_bytes, "max_wire_bytes", minimum=1024)
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._state_path: Path | None = Path(state_path) if state_path is not None else None
        if self._state_path is not None:
            self._load_persisted_mode()

        self._lock = RLock()
        self._history: dict[str, deque[tuple[datetime, Decimal]]] = {}
        self._latest_quotes: list[MacroContractQuote] = []
        self._last_refresh_dt: datetime | None = None
        self._kalshi_status: str = "STANDBY"
        self._polymarket_status: str = "STANDBY"
        self._kalshi_error: str | None = None
        self._polymarket_error: str | None = None
        self._refresh_count: int = 0
        self._shadow_proposals_observed: int = 0
        self._shadow_would_pause: int = 0
        self._shadow_would_throttle: int = 0
        self._shadow_aligned_usd_bias: int = 0
        self._shadow_against_usd_bias: int = 0
        self._last_mode_updated_at: str | None = None
        self._last_mode_updated_by: str = "system_init"
        self._ai_usage_count: int = 0
        self._prompt_injections_count: int = 0
        self._explainer_reads_count: int = 0
        self._last_used_dt: datetime | None = None
        self._last_usage_kind: str = "NONE"
        self._last_usage_symbol: str | None = None
        self._last_usage_detail: str | None = None

    @property
    def enforcement_mode(self) -> str:
        with self._lock:
            return self._enforcement_mode

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def _load_persisted_mode(self) -> None:
        if self._state_path is None:
            return
        try:
            if self._state_path.is_symlink() or not self._state_path.exists():
                return
            raw = self._state_path.read_text(encoding="utf-8")
            if len(raw) > 4096:
                return
            doc = json.loads(raw)
            if not isinstance(doc, dict):
                return
            persisted_mode = str(doc.get("enforcement_mode") or "").strip().upper()
            if persisted_mode in VALID_ENFORCEMENT_MODES:
                self._enforcement_mode = persisted_mode
            persisted_enabled = doc.get("enabled")
            if type(persisted_enabled) is bool:
                self._enabled = persisted_enabled
        except (OSError, ValueError, TypeError):
            return

    def _save_persisted_mode_unlocked(self) -> None:
        if self._state_path is None:
            return
        payload = json.dumps(
            {
                "schema": "cas-forex.macro-radar-mode/1",
                "enforcement_mode": self._enforcement_mode,
                "enabled": bool(self._enabled),
                "updated_at": self._last_mode_updated_at,
                "updated_by": self._last_mode_updated_by,
            },
            indent=2,
            sort_keys=True,
        ) + "\n"
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            if self._state_path.is_symlink():
                return
            tmp_path = self._state_path.with_suffix(".json.tmp")
            if tmp_path.is_symlink():
                return
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self._state_path)
        except OSError:
            return

    def set_enforcement_mode(self, mode: str, *, actor: str = "owner") -> dict[str, Any]:
        norm = str(mode or "").strip().upper()
        if norm not in VALID_ENFORCEMENT_MODES:
            raise ContractError(f"Unsupported macro radar mode {mode!r}; expected SHADOW or ACTIVE_GUARD")
        clean_actor = _clean_text(actor or "owner", 64) or "owner"
        with self._lock:
            self._enforcement_mode = norm
            self._last_mode_updated_at = _iso_utc(self._clock())
            self._last_mode_updated_by = clean_actor
            self._save_persisted_mode_unlocked()
        return self.snapshot()

    def set_enabled(self, enabled: bool, *, actor: str = "owner") -> dict[str, Any]:
        if type(enabled) is not bool:
            raise ContractError("enabled must be a boolean")
        clean_actor = _clean_text(actor or "owner", 64) or "owner"
        with self._lock:
            self._enabled = enabled
            self._last_mode_updated_at = _iso_utc(self._clock())
            self._last_mode_updated_by = clean_actor
            self._save_persisted_mode_unlocked()
        return self.snapshot()

    def _fetch_bytes(self, url: str) -> bytes:
        safe_url = validate_macro_radar_url(url)
        if self._transport is not None:
            raw = self._transport(safe_url, self._timeout_seconds, self._max_wire_bytes)
            if not isinstance(raw, bytes) or len(raw) == 0 or len(raw) > self._max_wire_bytes:
                raise ContractError("Macro radar transport returned invalid payload size")
            return raw
        return _https_get_macro_radar(
            safe_url,
            timeout_seconds=self._timeout_seconds,
            max_bytes=self._max_wire_bytes,
        )

    def _parse_kalshi_markets(
        self,
        raw_bytes: bytes,
        *,
        category: str,
        observed_iso: str,
    ) -> list[MacroContractQuote]:
        doc = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(doc, Mapping):
            return []
        mkts = doc.get("markets")
        if not isinstance(mkts, list):
            return []

        candidates: list[tuple[str, Decimal, MacroContractQuote]] = []
        for item in mkts:
            if not isinstance(item, Mapping):
                continue
            ticker = _clean_text(item.get("ticker"), 64)
            title = _clean_text(item.get("title") or item.get("subtitle") or ticker, 140)
            if not ticker or not title:
                continue
            bid = _parse_prob_decimal(item.get("yes_bid_dollars"))
            if bid is None:
                bid = _parse_prob_decimal(item.get("yes_bid"), allow_cents_int=True)
            ask = _parse_prob_decimal(item.get("yes_ask_dollars"))
            if ask is None:
                ask = _parse_prob_decimal(item.get("yes_ask"), allow_cents_int=True)
            last_p = _parse_prob_decimal(item.get("last_price_dollars"))
            if last_p is None:
                last_p = _parse_prob_decimal(item.get("last_price"), allow_cents_int=True)

            prob: Decimal | None = None
            spread: Decimal | None = None
            if bid is not None and ask is not None and ask >= bid and (bid > Decimal("0") or ask < Decimal("1")):
                spread = (ask - bid).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
                if spread <= Decimal("0.20"):
                    prob = ((bid + ask) / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
            if prob is None and last_p is not None and last_p > Decimal("0"):
                prob = last_p
            if prob is None and bid is not None and ask is not None and ask >= bid:
                prob = ((bid + ask) / Decimal("2")).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
            if prob is None:
                continue

            vol = _parse_optional_nonneg_decimal(item.get("volume_24h") or item.get("volume"))
            close_raw = item.get("close_time")
            close_txt = _clean_text(close_raw, 40) if isinstance(close_raw, str) and close_raw.strip() else None
            # Prefer nearest upcoming meeting date (YYYY-MM), then highest-signal contracts (tight spread, non-tail)
            close_bucket = close_txt[:7] if close_txt and len(close_txt) >= 7 else "9999-99"
            informativeness = Decimal("1") - (abs(prob - Decimal("0.50")) * Decimal("2"))
            if spread is not None and spread <= Decimal("0.05"):
                informativeness += Decimal("0.35")
            if prob >= Decimal("0.80"):
                # Keep clear front-runner consensus contracts (e.g., 93.5% Dec Fed hike) highly visible!
                informativeness += Decimal("0.75")
            elif prob <= Decimal("0.05"):
                informativeness -= Decimal("0.50")

            quote = MacroContractQuote(
                source="KALSHI",
                contract_id=ticker,
                category=category,
                title=title,
                yes_prob=prob,
                spread=spread,
                volume_usd=vol,
                usd_effect=_classify_usd_direction_effect(category, title),
                observed_at=observed_iso,
                close_time=close_txt,
            )
            candidates.append((close_bucket, informativeness, quote))

        candidates.sort(key=lambda triple: (triple[0], -triple[1], triple[2].contract_id))
        return [q for _, _, q in candidates[:2]]

    def _parse_polymarket_markets(
        self,
        raw_bytes: bytes,
        *,
        observed_iso: str,
    ) -> list[MacroContractQuote]:
        doc = json.loads(raw_bytes.decode("utf-8"))
        items = doc if isinstance(doc, list) else (doc.get("markets") if isinstance(doc, Mapping) else [])
        if not isinstance(items, list):
            return []

        out: list[tuple[int, Decimal, MacroContractQuote]] = []
        for item in items:
            if not isinstance(item, Mapping):
                continue
            question = _clean_text(item.get("question") or item.get("title"), 140)
            if not question:
                continue
            cat = _classify_macro_category(question)
            if cat is None:
                continue
            slug = _clean_text(item.get("slug") or item.get("id") or question[:32], 80)
            raw_prices = item.get("outcomePrices")
            prices_list: list[Any] = []
            if isinstance(raw_prices, str):
                try:
                    parsed_pl = json.loads(raw_prices)
                    if isinstance(parsed_pl, list):
                        prices_list = parsed_pl
                except (json.JSONDecodeError, ValueError):
                    prices_list = []
            elif isinstance(raw_prices, list):
                prices_list = raw_prices
            if not prices_list:
                continue
            yes_p = _parse_prob_decimal(prices_list[0])
            if yes_p is None:
                continue
            vol = _parse_optional_nonneg_decimal(item.get("volume24hr") or item.get("volumeNum") or item.get("volume"))
            end_raw = item.get("endDate")
            end_txt = _clean_text(end_raw, 40) if isinstance(end_raw, str) and end_raw.strip() else None
            # Prioritize actively priced contracts (yes_prob >= 3%) over <3% deep tails, then by 24h volume
            tier = 1 if yes_p >= Decimal("0.03") else 0
            score = vol if vol is not None else Decimal("0")
            quote = MacroContractQuote(
                source="POLYMARKET",
                contract_id=slug,
                category=cat,
                title=question,
                yes_prob=yes_p,
                spread=None,
                volume_usd=vol,
                usd_effect=_classify_usd_direction_effect(cat, question),
                observed_at=observed_iso,
                close_time=end_txt,
            )
            out.append((tier, score, quote))

        out.sort(key=lambda triple: (-triple[0], -triple[1], triple[2].contract_id))
        return [q for _, _, q in out[:6]]

    def refresh(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Poll read-only Kalshi and Polymarket public macro contracts and update rolling odds history."""
        ts_dt = now if now is not None else self._clock()
        if ts_dt.tzinfo is None:
            ts_dt = ts_dt.replace(tzinfo=timezone.utc)
        else:
            ts_dt = ts_dt.astimezone(timezone.utc)
        observed_iso = _iso_utc(ts_dt)

        kalshi_quotes: list[MacroContractQuote] = []
        kalshi_ok_calls = 0
        kalshi_err: str | None = None
        if self._kalshi_enabled:
            for series_ticker, category in self._kalshi_series:
                url = (
                    f"https://{self._kalshi_host}/trade-api/v2/markets"
                    f"?status=open&series_ticker={series_ticker}&limit=80"
                )
                try:
                    raw = self._fetch_bytes(url)
                    parsed_q = self._parse_kalshi_markets(raw, category=category, observed_iso=observed_iso)
                    kalshi_quotes.extend(parsed_q)
                    kalshi_ok_calls += 1
                except Exception as exc_k:
                    kalshi_err = type(exc_k).__name__

        poly_quotes: list[MacroContractQuote] = []
        poly_ok = False
        poly_err: str | None = None
        if self._polymarket_enabled:
            p_url = (
                "https://gamma-api.polymarket.com/markets"
                "?active=true&closed=false&limit=50&order=volume24hr&ascending=false"
            )
            try:
                raw_p = self._fetch_bytes(p_url)
                poly_quotes = self._parse_polymarket_markets(raw_p, observed_iso=observed_iso)
                poly_ok = True
            except Exception as exc_p:
                poly_err = type(exc_p).__name__

        # Balance surfaced contracts cleanly across Kalshi (up to 7) and Polymarket (up to 5),
        # then backfill remaining slots up to MAX_SURFACED_CONTRACTS so neither venue crowds out the other.
        k_primary = kalshi_quotes[:7]
        p_primary = poly_quotes[:5]
        remainder = kalshi_quotes[7:] + poly_quotes[5:]
        combined = k_primary + p_primary + remainder
        with self._lock:
            if not self._kalshi_enabled:
                self._kalshi_status = "DISABLED"
            elif kalshi_ok_calls > 0:
                self._kalshi_status = "LIVE"
                self._kalshi_error = None
            else:
                self._kalshi_status = "OFFLINE"
                self._kalshi_error = kalshi_err

            if not self._polymarket_enabled:
                self._polymarket_status = "DISABLED"
            elif poly_ok:
                self._polymarket_status = "LIVE"
                self._polymarket_error = None
            else:
                self._polymarket_status = "OFFLINE"
                self._polymarket_error = poly_err

            if combined or kalshi_ok_calls > 0 or poly_ok:
                self._last_refresh_dt = ts_dt
                self._refresh_count += 1
                # Deduplicate by (source, contract_id) preserving order
                dedup: list[MacroContractQuote] = []
                seen_ids: set[str] = set()
                for q in combined:
                    key = f"{q.source}:{q.contract_id}"
                    if key in seen_ids:
                        continue
                    seen_ids.add(key)
                    dedup.append(q)
                    hist = self._history.get(key)
                    if hist is None:
                        if len(self._history) >= MAX_TRACKED_CONTRACTS:
                            oldest_key = next(iter(self._history))
                            self._history.pop(oldest_key, None)
                        hist = deque(maxlen=MAX_HISTORY_POINTS_PER_CONTRACT)
                        self._history[key] = hist
                    hist.append((ts_dt, q.yes_prob))
                self._latest_quotes = dedup[:MAX_SURFACED_CONTRACTS]

        return self.snapshot(now=ts_dt)

    def _window_jump_pct_unlocked(self, key: str, current_prob: Decimal, now_dt: datetime) -> Decimal:
        hist = self._history.get(key)
        if not hist:
            return Decimal("0.00")
        cutoff = now_dt - timedelta(seconds=self._shock_window_seconds)
        baseline_prob: Decimal | None = None
        for pt_dt, pt_prob in hist:
            if pt_dt >= cutoff:
                baseline_prob = pt_prob
                break
        if baseline_prob is None:
            return Decimal("0.00")
        delta_pct = (current_prob - baseline_prob) * Decimal("100")
        return delta_pct.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    def record_ai_usage(
        self,
        *,
        usage_kind: str,
        symbol: str | None = None,
        detail: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        """Record a verified AI read/use of live Kalshi & Polymarket data for the blinking indicator."""
        kind = str(usage_kind or "").strip().upper()
        if kind not in VALID_AI_USAGE_KINDS:
            raise ContractError(f"Unsupported AI usage kind {usage_kind!r}")
        now_dt = now if now is not None else self._clock()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        else:
            now_dt = now_dt.astimezone(timezone.utc)
        clean_sym = _clean_text(symbol, 24).upper() if symbol else None
        clean_det = _clean_text(detail, 180) if detail else None
        with self._lock:
            if not self._enabled or self._last_refresh_dt is None or not self._latest_quotes:
                return False
            age_s = int(max(0.0, (now_dt - self._last_refresh_dt).total_seconds()))
            if age_s > self._stale_after_seconds:
                return False
            self._ai_usage_count += 1
            if kind == "AI_MODEL_ANALYSIS":
                self._prompt_injections_count += 1
            elif kind == "VOICE_EXPLAINER":
                self._explainer_reads_count += 1
            self._last_used_dt = now_dt
            self._last_usage_kind = kind
            self._last_usage_symbol = clean_sym or None
            self._last_usage_detail = clean_det or None
            return True

    def observe_trade_proposal(
        self,
        *,
        symbol: str,
        side: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Record shadow-mode evaluation for an AI trade proposal and return current guard directive."""
        snap = self.snapshot(now=now)
        sym_up = str(symbol or "").strip().upper()
        side_up = str(side or "").strip().upper()
        usd_bias = str(snap["usd_bias"])

        proposal_usd_dir = "NEUTRAL"
        if len(sym_up) == 6 and sym_up.isalpha():
            base_ccy, quote_ccy = sym_up[:3], sym_up[3:]
            if base_ccy == "USD":
                proposal_usd_dir = "BULLISH_USD" if side_up == "BUY" else "BEARISH_USD"
            elif quote_ccy == "USD":
                proposal_usd_dir = "BEARISH_USD" if side_up == "BUY" else "BULLISH_USD"
        elif sym_up == "XAUUSD":
            proposal_usd_dir = "BEARISH_USD" if side_up == "BUY" else "BULLISH_USD"

        aligned = usd_bias != BIAS_NEUTRAL and proposal_usd_dir == usd_bias
        against = usd_bias != BIAS_NEUTRAL and proposal_usd_dir != "NEUTRAL" and proposal_usd_dir != usd_bias
        adv = str(snap["advisory_action"])
        fresh = bool(snap["fresh"])
        active_enforced = bool(snap["enabled"]) and snap["enforcement_mode"] == ENFORCEMENT_MODE_ACTIVE_GUARD and fresh

        if bool(snap["enabled"]) and fresh:
            self.record_ai_usage(
                usage_kind="TRADE_PROPOSAL_CHECK",
                symbol=sym_up,
                detail=f"Checked {sym_up} {side_up} vs {usd_bias} ({snap['weather_level']})",
                now=now,
            )
        with self._lock:
            self._shadow_proposals_observed += 1
            if fresh and adv == ADVISORY_PAUSE_NEW_ENTRIES:
                self._shadow_would_pause += 1
            elif fresh and adv in (ADVISORY_DIAL_SAFE_020, ADVISORY_CAUTIOUS_SIZE):
                self._shadow_would_throttle += 1
            if aligned:
                self._shadow_aligned_usd_bias += 1
            elif against:
                self._shadow_against_usd_bias += 1

        profit_mech = (
            "BUY_PROFITS_WHEN_PRICE_RISES"
            if side_up == "BUY"
            else ("SELL_PROFITS_WHEN_PRICE_FALLS" if side_up == "SELL" else "NEUTRAL")
        )
        dir_fit = "ALIGNED_TAILWIND" if aligned else ("AGAINST_HEADWIND" if against else "NEUTRAL")
        if dir_fit == "ALIGNED_TAILWIND":
            dir_guidance = (
                f"TAILWIND: {usd_bias} supports {side_up} {sym_up} "
                f"({'profits on price rise' if side_up == 'BUY' else 'profits on price fall'})."
            )
        elif dir_fit == "AGAINST_HEADWIND":
            dir_guidance = (
                f"HEADWIND: {usd_bias} opposes {side_up} {sym_up}; require extra confirmation."
            )
        else:
            dir_guidance = (
                f"NEUTRAL macro wind for {side_up} {sym_up} "
                f"({'BUY earns on rise' if side_up == 'BUY' else 'SELL earns on fall'})."
            )
        return {
            "enforced": active_enforced,
            "pause_new_entries": active_enforced and adv == ADVISORY_PAUSE_NEW_ENTRIES,
            "risk_cap_bps": snap["recommended_risk_cap_bps"] if active_enforced else None,
            "advisory_action": adv,
            "weather_level": snap["weather_level"],
            "usd_bias": usd_bias,
            "aligned_with_usd_bias": aligned,
            "against_usd_bias": against,
            "directional_fit": dir_fit,
            "profit_mechanism": profit_mech,
            "directional_guidance": dir_guidance,
            "reason": (
                f"MACRO_RADAR_{snap['weather_level']} ({snap['weather_summary']})"
                if active_enforced and adv != ADVISORY_NORMAL
                else None
            ),
        }

    def snapshot(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Strictly zero-write, float-free snapshot of Kalshi & Polymarket macro weather radar."""
        now_dt = now if now is not None else self._clock()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        else:
            now_dt = now_dt.astimezone(timezone.utc)

        with self._lock:
            quotes = list(self._latest_quotes)
            last_dt = self._last_refresh_dt
            k_st = self._kalshi_status
            p_st = self._polymarket_status
            k_err = self._kalshi_error
            p_err = self._polymarket_error
            mode = self._enforcement_mode
            enabled = self._enabled
            ref_cnt = self._refresh_count
            shadow_stats = {
                "proposals_observed": int(self._shadow_proposals_observed),
                "would_pause_count": int(self._shadow_would_pause),
                "would_throttle_count": int(self._shadow_would_throttle),
                "aligned_with_usd_bias": int(self._shadow_aligned_usd_bias),
                "against_usd_bias": int(self._shadow_against_usd_bias),
            }

            age_s: int | None = None
            fresh = False
            if last_dt is not None:
                delta_s = int(max(0.0, (now_dt - last_dt).total_seconds()))
                age_s = delta_s
                fresh = delta_s <= self._stale_after_seconds and len(quotes) > 0

            contract_rows: list[dict[str, Any]] = []
            max_abs_jump = Decimal("0.00")
            shock_events: list[dict[str, Any]] = []
            coin_flip_count = 0
            elevated_count = 0
            max_uncertainty = Decimal("0.00")
            hawkish_score = Decimal("0.00")
            dovish_score = Decimal("0.00")
            risk_off_score = Decimal("0.00")
            kalshi_count = 0
            poly_count = 0

            for q in quotes:
                if q.source == "KALSHI":
                    kalshi_count += 1
                else:
                    poly_count += 1
                key = f"{q.source}:{q.contract_id}"
                jump_pct = self._window_jump_pct_unlocked(key, q.yes_prob, now_dt)
                abs_jump = abs(jump_pct)
                if abs_jump > max_abs_jump:
                    max_abs_jump = abs_jump

                # Uncertainty: 1.00 at 50/50 coin-flip, 0.00 at 0% or 100% consensus
                unc = (Decimal("1") - (abs(q.yes_prob - Decimal("0.50")) * Decimal("2"))).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
                if unc > max_uncertainty:
                    max_uncertainty = unc
                is_coin_flip = Decimal("0.42") <= q.yes_prob <= Decimal("0.58")
                is_elevated = (not is_coin_flip) and (Decimal("0.32") <= q.yes_prob <= Decimal("0.68"))
                if is_coin_flip:
                    coin_flip_count += 1
                elif is_elevated:
                    elevated_count += 1

                is_shock = abs_jump >= self._shock_threshold_pct
                if is_shock:
                    shock_events.append(
                        {
                            "source": q.source,
                            "contract_id": q.contract_id,
                            "category": q.category,
                            "title": q.title,
                            "yes_pct": _q2(q.yes_prob * Decimal("100")),
                            "jump_15m_pct": _q2(jump_pct),
                        }
                    )

                # Big-picture USD direction & risk sentiment weighting
                weight = Decimal("1.00") if q.category in ("FED_RATE", "INFLATION_CPI", "JOBS_NFP") else Decimal("0.65")
                if q.usd_effect == "HAWKISH_USD" and q.yes_prob >= Decimal("0.55"):
                    hawkish_score += (q.yes_prob - Decimal("0.50")) * Decimal("2") * weight
                elif q.usd_effect == "DOVISH_USD" and q.yes_prob >= Decimal("0.55"):
                    dovish_score += (q.yes_prob - Decimal("0.50")) * Decimal("2") * weight
                if _is_risk_off_title(q.title) and q.yes_prob >= Decimal("0.55"):
                    risk_off_score += (q.yes_prob - Decimal("0.50")) * Decimal("2") * weight

                consensus_tag = (
                    "COIN_FLIP"
                    if is_coin_flip
                    else ("ELEVATED" if is_elevated else "CONSENSUS")
                )
                contract_rows.append(
                    {
                        "source": q.source,
                        "contract_id": q.contract_id,
                        "category": q.category,
                        "title": q.title,
                        "yes_prob": _q4(q.yes_prob),
                        "yes_pct": _q2(q.yes_prob * Decimal("100")),
                        "jump_15m_pct": _q2(jump_pct),
                        "shock_flag": is_shock,
                        "consensus_tag": consensus_tag,
                        "usd_effect": q.usd_effect,
                        "spread_pct": _q2(q.spread * Decimal("100")) if q.spread is not None else None,
                        "volume_usd": _q2(q.volume_usd) if q.volume_usd is not None else None,
                        "close_time": q.close_time,
                    }
                )

            if not quotes or not enabled:
                uncertainty_level = UNCERTAINTY_CALM
                weather_level = WEATHER_CLEAR
                advisory_action = ADVISORY_NORMAL
                rec_cap_bps: int | None = None
                weather_summary = (
                    "Macro Weather Radar paused by owner."
                    if not enabled
                    else "Waiting for live Kalshi and Polymarket macro odds."
                )
            else:
                if coin_flip_count > 0:
                    uncertainty_level = UNCERTAINTY_COIN_FLIP
                elif elevated_count > 0:
                    uncertainty_level = UNCERTAINTY_ELEVATED
                else:
                    uncertainty_level = UNCERTAINTY_CALM

                if max_abs_jump >= self._severe_shock_threshold_pct:
                    weather_level = WEATHER_SEVERE_STORM
                    advisory_action = ADVISORY_PAUSE_NEW_ENTRIES
                    rec_cap_bps = 0
                    weather_summary = (
                        f"Severe macro shock: crowd odds jumped {_q2(max_abs_jump)}% in 15 min — advise pausing new entries."
                    )
                elif max_abs_jump >= self._shock_threshold_pct:
                    weather_level = WEATHER_STORM
                    advisory_action = ADVISORY_DIAL_SAFE_020
                    rec_cap_bps = 20
                    weather_summary = (
                        f"Surprise odds jump ({_q2(max_abs_jump)}% in 15 min) — advise Safe 0.20% risk."
                    )
                elif coin_flip_count > 0:
                    weather_level = WEATHER_WATCH
                    advisory_action = ADVISORY_CAUTIOUS_SIZE
                    rec_cap_bps = 40
                    weather_summary = (
                        f"{coin_flip_count} key macro contract(s) split near 50/50 — elevated whipsaw watch (advise 0.40% cap)."
                    )
                else:
                    weather_level = WEATHER_CLEAR
                    advisory_action = ADVISORY_NORMAL
                    rec_cap_bps = None
                    weather_summary = "Macro crowd odds are calm and steady — normal trading conditions."

            net_usd = hawkish_score - dovish_score
            if net_usd >= Decimal("0.35"):
                usd_bias = BIAS_BULLISH_USD
            elif net_usd <= Decimal("-0.35"):
                usd_bias = BIAS_BEARISH_USD
            else:
                usd_bias = BIAS_NEUTRAL

            if max_abs_jump >= self._shock_threshold_pct or risk_off_score >= Decimal("0.50"):
                risk_sentiment = SENTIMENT_RISK_OFF
            elif quotes and coin_flip_count == 0 and risk_off_score < Decimal("0.15"):
                risk_sentiment = SENTIMENT_RISK_ON
            else:
                risk_sentiment = SENTIMENT_NEUTRAL

            return {
                "schema": MACRO_RADAR_SCHEMA,
                "read_only": True,
                "enabled": enabled,
                "enforcement_mode": mode,
                "shadow_mode": mode == ENFORCEMENT_MODE_SHADOW,
                "fresh": fresh,
                "observed_at": _iso_utc(last_dt) if last_dt is not None else None,
                "age_seconds": age_s,
                "refresh_count": int(ref_cnt),
                "sources": {
                    "kalshi": {
                        "status": k_st,
                        "contract_count": kalshi_count,
                        "last_error": k_err,
                    },
                    "polymarket": {
                        "status": p_st,
                        "contract_count": poly_count,
                        "last_error": p_err,
                    },
                },
                "weather_level": weather_level,
                "weather_summary": weather_summary,
                "advisory_action": advisory_action,
                "recommended_risk_cap_bps": rec_cap_bps,
                "uncertainty_level": uncertainty_level,
                "uncertainty_score": _q2(max_uncertainty),
                "coin_flip_count": int(coin_flip_count),
                "shock_active": max_abs_jump >= self._shock_threshold_pct,
                "max_odds_jump_pct": _q2(max_abs_jump),
                "shock_threshold_pct": _q2(self._shock_threshold_pct),
                "severe_shock_threshold_pct": _q2(self._severe_shock_threshold_pct),
                "shock_events": shock_events[:6],
                "usd_bias": usd_bias,
                "risk_sentiment": risk_sentiment,
                "shadow_stats": shadow_stats,
                "ai_usage": self._build_ai_usage_unlocked(now_dt=now_dt, enabled=enabled, fresh=fresh),
                "contracts": contract_rows,
            }

    def _build_ai_usage_unlocked(self, *, now_dt: datetime, enabled: bool, fresh: bool) -> dict[str, Any]:
        sec_since: int | None = None
        if self._last_used_dt is not None:
            sec_since = int(max(0.0, (now_dt - self._last_used_dt).total_seconds()))
        actively_using = bool(
            enabled
            and fresh
            and sec_since is not None
            and sec_since <= self._active_usage_window_seconds
        )
        kind_labels = {
            "MARKET_SCAN_WEATHER": "live market scan",
            "TRADE_PROPOSAL_CHECK": "trade idea check",
            "AI_MODEL_ANALYSIS": "AI model decision prompt",
            "DIAL_RISK_GUARD": "risk dial check",
            "VOICE_EXPLAINER": "Voice Explainer answer",
        }
        if not enabled:
            summary = "Macro Weather Radar is paused — AI is not reading Kalshi or Polymarket."
        elif not fresh:
            summary = "Waiting for fresh Kalshi & Polymarket odds before AI can use them."
        elif actively_using and sec_since is not None:
            k_lbl = kind_labels.get(self._last_usage_kind, "live analysis")
            sym_part = f" on {self._last_usage_symbol}" if self._last_usage_symbol else ""
            summary = f"AI actively using Kalshi & Polymarket ({k_lbl}{sym_part}, {sec_since}s ago)."
        elif self._last_used_dt is not None and sec_since is not None:
            k_lbl = kind_labels.get(self._last_usage_kind, "analysis")
            sym_part = f" on {self._last_usage_symbol}" if self._last_usage_symbol else ""
            summary = f"Standing by — last AI use was {sec_since}s ago ({k_lbl}{sym_part})."
        else:
            summary = "Ready — light will blink automatically whenever the AI reads Kalshi & Polymarket."
        return {
            "actively_using": actively_using,
            "active_window_seconds": int(self._active_usage_window_seconds),
            "total_uses": int(self._ai_usage_count),
            "prompt_injections_count": int(self._prompt_injections_count),
            "explainer_reads_count": int(self._explainer_reads_count),
            "last_used_at": _iso_utc(self._last_used_dt) if self._last_used_dt is not None else None,
            "seconds_since_last_use": sec_since,
            "last_usage_kind": self._last_usage_kind,
            "last_usage_symbol": self._last_usage_symbol,
            "last_usage_summary": summary[:220],
        }

    def compact_summary(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Compact float-free summary for AutonomousAiTrader status and Voice Explainer context."""
        snap = self.snapshot(now=now)
        top_contracts = [
            {
                "source": c["source"],
                "category": c["category"],
                "title": c["title"],
                "yes_pct": c["yes_pct"],
                "jump_15m_pct": c["jump_15m_pct"],
            }
            for c in snap["contracts"][:4]
        ]
        return {
            "enabled": snap["enabled"],
            "enforcement_mode": snap["enforcement_mode"],
            "shadow_mode": snap["shadow_mode"],
            "fresh": snap["fresh"],
            "weather_level": snap["weather_level"],
            "weather_summary": snap["weather_summary"],
            "advisory_action": snap["advisory_action"],
            "recommended_risk_cap_bps": snap["recommended_risk_cap_bps"],
            "uncertainty_level": snap["uncertainty_level"],
            "shock_active": snap["shock_active"],
            "max_odds_jump_pct": snap["max_odds_jump_pct"],
            "usd_bias": snap["usd_bias"],
            "risk_sentiment": snap["risk_sentiment"],
            "kalshi_status": snap["sources"]["kalshi"]["status"],
            "polymarket_status": snap["sources"]["polymarket"]["status"],
            "contract_count": len(snap["contracts"]),
            "shadow_stats": snap["shadow_stats"],
            "ai_usage": snap["ai_usage"],
            "top_contracts": top_contracts,
        }
