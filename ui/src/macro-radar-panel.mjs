// Phase 1 Read-Only Kalshi & Polymarket Macro Weather Radar UI Panel.
// Strictly read-only public odds display ($0.00 trading risk).
// Strict CSP compliance: declarative class styling, DOMParser replaceChildren patching, full HTML escaping.

export const MACRO_RADAR_SCHEMA = 'cas-forex.macro-weather-radar/1';

export const STATIC_MACRO_RADAR = Object.freeze({
  schema: MACRO_RADAR_SCHEMA,
  readOnly: true,
  enabled: true,
  enforcementMode: 'SHADOW',
  shadowMode: true,
  fresh: false,
  observedAt: null,
  ageSeconds: null,
  refreshCount: 0,
  ownerControlsAllowed: false,
  sources: Object.freeze({
    kalshi: Object.freeze({ status: 'STANDBY', contractCount: 0, lastError: null }),
    polymarket: Object.freeze({ status: 'STANDBY', contractCount: 0, lastError: null }),
  }),
  weatherLevel: 'CLEAR',
  weatherSummary: 'Waiting for live Kalshi and Polymarket macro odds.',
  advisoryAction: 'NORMAL',
  recommendedRiskCapBps: null,
  uncertaintyLevel: 'CALM',
  uncertaintyScore: '0.00',
  coinFlipCount: 0,
  shockActive: false,
  maxOddsJumpPct: '0.00',
  shockThresholdPct: '10.00',
  severeShockThresholdPct: '15.00',
  shockEvents: Object.freeze([]),
  usdBias: 'NEUTRAL',
  riskSentiment: 'NEUTRAL',
  shadowStats: Object.freeze({
    proposalsObserved: 0,
    wouldPauseCount: 0,
    wouldThrottleCount: 0,
    alignedWithUsdBias: 0,
    againstUsdBias: 0,
  }),
  aiUsage: Object.freeze({
    activelyUsing: false,
    activeWindowSeconds: 45,
    totalUses: 0,
    promptInjectionsCount: 0,
    explainerReadsCount: 0,
    lastUsedAt: null,
    secondsSinceLastUse: null,
    lastUsageKind: 'NONE',
    lastUsageSymbol: null,
    lastUsageSummary: 'Ready — light will blink automatically whenever the AI reads Kalshi & Polymarket.',
  }),
  contracts: Object.freeze([]),
});

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeInt(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : fallback;
}

function safeDecStr(value, fallback = '0.00') {
  if (value === null || value === undefined || value === '') return fallback;
  const txt = String(value).trim();
  return /^-?(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,6})?$/.test(txt) ? txt : fallback;
}

function normalizeSource(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { status: 'STANDBY', contractCount: 0, lastError: null };
  }
  const st = String(raw.status ?? 'STANDBY').trim().toUpperCase();
  const validSt = ['STANDBY', 'LIVE', 'OFFLINE', 'DISABLED'].includes(st) ? st : 'STANDBY';
  return {
    status: validSt,
    contractCount: safeInt(raw.contract_count ?? raw.contractCount, 0),
    lastError: raw.last_error ?? raw.lastError ? String(raw.last_error ?? raw.lastError).slice(0, 80) : null,
  };
}

function normalizeContract(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const srcRaw = String(raw.source ?? '').trim().toUpperCase();
  const source = srcRaw === 'POLYMARKET' ? 'POLYMARKET' : 'KALSHI';
  const cid = String(raw.contract_id ?? raw.contractId ?? '').trim().slice(0, 100);
  const title = String(raw.title ?? '').trim().slice(0, 160);
  if (!cid || !title) return null;
  const cTagRaw = String(raw.consensus_tag ?? raw.consensusTag ?? 'CONSENSUS').trim().toUpperCase();
  const consensusTag = ['CONSENSUS', 'ELEVATED', 'COIN_FLIP'].includes(cTagRaw) ? cTagRaw : 'CONSENSUS';
  const uEffRaw = String(raw.usd_effect ?? raw.usdEffect ?? 'NEUTRAL').trim().toUpperCase();
  const usdEffect = ['HAWKISH_USD', 'DOVISH_USD', 'NEUTRAL'].includes(uEffRaw) ? uEffRaw : 'NEUTRAL';
  return {
    source,
    contractId: cid,
    category: String(raw.category ?? 'MACRO_SHOCK').trim().toUpperCase().slice(0, 40),
    title,
    yesProb: safeDecStr(raw.yes_prob ?? raw.yesProb, '0.0000'),
    yesPct: safeDecStr(raw.yes_pct ?? raw.yesPct, '0.00'),
    jump15mPct: safeDecStr(raw.jump_15m_pct ?? raw.jump15mPct, '0.00'),
    shockFlag: Boolean(raw.shock_flag ?? raw.shockFlag),
    consensusTag,
    usdEffect,
    spreadPct: raw.spread_pct !== null && raw.spread_pct !== undefined
      ? safeDecStr(raw.spread_pct, '0.00')
      : (raw.spreadPct !== null && raw.spreadPct !== undefined ? safeDecStr(raw.spreadPct, '0.00') : null),
    volumeUsd: raw.volume_usd !== null && raw.volume_usd !== undefined
      ? safeDecStr(raw.volume_usd, '0.00')
      : (raw.volumeUsd !== null && raw.volumeUsd !== undefined ? safeDecStr(raw.volumeUsd, '0.00') : null),
    closeTime: raw.close_time ?? raw.closeTime ? String(raw.close_time ?? raw.closeTime).slice(0, 48) : null,
  };
}

export function normalizeMacroRadar(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return STATIC_MACRO_RADAR;
  }
  const modeRaw = String(raw.enforcement_mode ?? raw.enforcementMode ?? 'SHADOW').trim().toUpperCase();
  const enforcementMode = modeRaw === 'ACTIVE_GUARD' ? 'ACTIVE_GUARD' : 'SHADOW';
  const wRaw = String(raw.weather_level ?? raw.weatherLevel ?? 'CLEAR').trim().toUpperCase();
  const weatherLevel = ['CLEAR', 'WATCH', 'STORM', 'SEVERE_STORM'].includes(wRaw) ? wRaw : 'CLEAR';
  const advRaw = String(raw.advisory_action ?? raw.advisoryAction ?? 'NORMAL').trim().toUpperCase();
  const advisoryAction = ['NORMAL', 'CAUTIOUS_SIZE', 'DIAL_SAFE_020', 'PAUSE_NEW_ENTRIES'].includes(advRaw) ? advRaw : 'NORMAL';
  const uncRaw = String(raw.uncertainty_level ?? raw.uncertaintyLevel ?? 'CALM').trim().toUpperCase();
  const uncertaintyLevel = ['CALM', 'ELEVATED', 'COIN_FLIP'].includes(uncRaw) ? uncRaw : 'CALM';
  const biasRaw = String(raw.usd_bias ?? raw.usdBias ?? 'NEUTRAL').trim().toUpperCase();
  const usdBias = ['BULLISH_USD', 'BEARISH_USD', 'NEUTRAL'].includes(biasRaw) ? biasRaw : 'NEUTRAL';
  const sentRaw = String(raw.risk_sentiment ?? raw.riskSentiment ?? 'NEUTRAL').trim().toUpperCase();
  const riskSentiment = ['RISK_ON', 'RISK_OFF', 'NEUTRAL'].includes(sentRaw) ? sentRaw : 'NEUTRAL';

  const rawCap = raw.recommended_risk_cap_bps ?? raw.recommendedRiskCapBps;
  const recommendedRiskCapBps = (typeof rawCap === 'number' && Number.isFinite(rawCap) && rawCap >= 0 && rawCap <= 100)
    ? Math.trunc(rawCap)
    : null;

  const rawAge = raw.age_seconds ?? raw.ageSeconds;
  const ageSeconds = (typeof rawAge === 'number' && Number.isFinite(rawAge) && rawAge >= 0) ? Math.trunc(rawAge) : null;

  const rawShadow = raw.shadow_stats ?? raw.shadowStats ?? {};
  const shadowStats = {
    proposalsObserved: safeInt(rawShadow.proposals_observed ?? rawShadow.proposalsObserved, 0),
    wouldPauseCount: safeInt(rawShadow.would_pause_count ?? rawShadow.wouldPauseCount, 0),
    wouldThrottleCount: safeInt(rawShadow.would_throttle_count ?? rawShadow.wouldThrottleCount, 0),
    alignedWithUsdBias: safeInt(rawShadow.aligned_with_usd_bias ?? rawShadow.alignedWithUsdBias, 0),
    againstUsdBias: safeInt(rawShadow.against_usd_bias ?? rawShadow.againstUsdBias, 0),
  };

  const rawContracts = Array.isArray(raw.contracts) ? raw.contracts : [];
  const contracts = rawContracts.map(normalizeContract).filter(Boolean).slice(0, 16);

  const rawShocks = Array.isArray(raw.shock_events ?? raw.shockEvents) ? (raw.shock_events ?? raw.shockEvents) : [];
  const shockEvents = rawShocks
    .filter((s) => s && typeof s === 'object' && !Array.isArray(s))
    .slice(0, 6)
    .map((s) => ({
      source: String(s.source ?? 'KALSHI').trim().toUpperCase() === 'POLYMARKET' ? 'POLYMARKET' : 'KALSHI',
      contractId: String(s.contract_id ?? s.contractId ?? '').slice(0, 100),
      category: String(s.category ?? 'MACRO_SHOCK').slice(0, 40),
      title: String(s.title ?? '').slice(0, 160),
      yesPct: safeDecStr(s.yes_pct ?? s.yesPct, '0.00'),
      jump15mPct: safeDecStr(s.jump_15m_pct ?? s.jump15mPct, '0.00'),
    }));

  const rawUsage = raw.ai_usage ?? raw.aiUsage ?? {};
  const rawSecUse = rawUsage.seconds_since_last_use ?? rawUsage.secondsSinceLastUse;
  const secondsSinceLastUse = (typeof rawSecUse === 'number' && Number.isFinite(rawSecUse) && rawSecUse >= 0)
    ? Math.trunc(rawSecUse)
    : null;
  const rawKind = String(rawUsage.last_usage_kind ?? rawUsage.lastUsageKind ?? 'NONE').trim().toUpperCase();
  const validKinds = ['NONE', 'MARKET_SCAN_WEATHER', 'TRADE_PROPOSAL_CHECK', 'AI_MODEL_ANALYSIS', 'DIAL_RISK_GUARD', 'VOICE_EXPLAINER'];
  const lastUsageKind = validKinds.includes(rawKind) ? rawKind : 'NONE';
  const rawSym = rawUsage.last_usage_symbol ?? rawUsage.lastUsageSymbol;
  const lastUsageSymbol = rawSym ? String(rawSym).trim().toUpperCase().slice(0, 24) : null;
  const aiUsage = {
    activelyUsing: Boolean(rawUsage.actively_using ?? rawUsage.activelyUsing),
    activeWindowSeconds: Math.max(5, safeInt(rawUsage.active_window_seconds ?? rawUsage.activeWindowSeconds, 45)),
    totalUses: safeInt(rawUsage.total_uses ?? rawUsage.totalUses, 0),
    promptInjectionsCount: safeInt(rawUsage.prompt_injections_count ?? rawUsage.promptInjectionsCount, 0),
    explainerReadsCount: safeInt(rawUsage.explainer_reads_count ?? rawUsage.explainerReadsCount, 0),
    lastUsedAt: rawUsage.last_used_at ?? rawUsage.lastUsedAt ? String(rawUsage.last_used_at ?? rawUsage.lastUsedAt).slice(0, 40) : null,
    secondsSinceLastUse,
    lastUsageKind,
    lastUsageSymbol,
    lastUsageSummary: String(rawUsage.last_usage_summary ?? rawUsage.lastUsageSummary ?? STATIC_MACRO_RADAR.aiUsage.lastUsageSummary).slice(0, 240),
  };

  const rawSources = raw.sources && typeof raw.sources === 'object' ? raw.sources : {};
  return {
    schema: MACRO_RADAR_SCHEMA,
    readOnly: true,
    enabled: raw.enabled !== false,
    enforcementMode,
    shadowMode: enforcementMode === 'SHADOW',
    fresh: Boolean(raw.fresh),
    observedAt: raw.observed_at ?? raw.observedAt ? String(raw.observed_at ?? raw.observedAt).slice(0, 40) : null,
    ageSeconds,
    refreshCount: safeInt(raw.refresh_count ?? raw.refreshCount, 0),
    ownerControlsAllowed: Boolean(raw.owner_controls_allowed ?? raw.ownerControlsAllowed),
    sources: {
      kalshi: normalizeSource(rawSources.kalshi),
      polymarket: normalizeSource(rawSources.polymarket),
    },
    weatherLevel,
    weatherSummary: String(raw.weather_summary ?? raw.weatherSummary ?? STATIC_MACRO_RADAR.weatherSummary).slice(0, 240),
    advisoryAction,
    recommendedRiskCapBps,
    uncertaintyLevel,
    uncertaintyScore: safeDecStr(raw.uncertainty_score ?? raw.uncertaintyScore, '0.00'),
    coinFlipCount: safeInt(raw.coin_flip_count ?? raw.coinFlipCount, 0),
    shockActive: Boolean(raw.shock_active ?? raw.shockActive),
    maxOddsJumpPct: safeDecStr(raw.max_odds_jump_pct ?? raw.maxOddsJumpPct, '0.00'),
    shockThresholdPct: safeDecStr(raw.shock_threshold_pct ?? raw.shockThresholdPct, '10.00'),
    severeShockThresholdPct: safeDecStr(raw.severe_shock_threshold_pct ?? raw.severeShockThresholdPct, '15.00'),
    shockEvents,
    usdBias,
    riskSentiment,
    shadowStats,
    aiUsage,
    contracts,
  };
}

export function resolveCockpitMacroRadar(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) {
    return STATIC_MACRO_RADAR;
  }
  const raw = state.macroRadar ?? state.macro_radar ?? null;
  if (!raw) return STATIC_MACRO_RADAR;
  const norm = normalizeMacroRadar(raw);
  if (typeof state.ownerControlsAllowed === 'boolean' && raw.owner_controls_allowed === undefined && raw.ownerControlsAllowed === undefined) {
    return { ...norm, ownerControlsAllowed: state.ownerControlsAllowed };
  }
  return norm;
}

function weatherBadgeMeta(level) {
  if (level === 'SEVERE_STORM') return { cls: 'mr-badge-severe', label: 'SEVERE STORM · PAUSE NEW' };
  if (level === 'STORM') return { cls: 'mr-badge-storm', label: 'STORM · SAFE 0.20%' };
  if (level === 'WATCH') return { cls: 'mr-badge-watch', label: 'WATCH · 50/50 SPLIT' };
  return { cls: 'mr-badge-clear', label: 'CLEAR · CALM ODDS' };
}

function advisoryPlainText(action) {
  if (action === 'PAUSE_NEW_ENTRIES') return 'Pause new entries (keep stops active)';
  if (action === 'DIAL_SAFE_020') return 'Dial trade risk down to 0.20% (Safe)';
  if (action === 'CAUTIOUS_SIZE') return 'Stay smaller (0.40% cap)';
  return 'Normal trading conditions';
}

function usdBiasPlainText(bias) {
  if (bias === 'BULLISH_USD') return 'Stronger U.S. Dollar';
  if (bias === 'BEARISH_USD') return 'Weaker U.S. Dollar';
  return 'Balanced / Neutral';
}

function sentimentPlainText(sent) {
  if (sent === 'RISK_ON') return 'Calm (Risk-On)';
  if (sent === 'RISK_OFF') return 'Cautious (Risk-Off)';
  return 'Mixed / Neutral';
}

function categoryPlainText(cat) {
  const map = {
    FED_RATE: 'Fed Rates',
    INFLATION_CPI: 'Inflation (CPI)',
    JOBS_NFP: 'Jobs Report',
    GDP_GROWTH: 'Economic Growth',
    RECESSION: 'Recession',
    TARIFFS_TRADE: 'Tariffs & Trade',
    MACRO_SHOCK: 'Macro Event',
  };
  return map[cat] ?? cat;
}

function consensusPlainMeta(tag) {
  if (tag === 'COIN_FLIP') return { cls: 'mr-tag-coinflip', label: '50/50 Split' };
  if (tag === 'ELEVATED') return { cls: 'mr-tag-elevated', label: 'Uncertain' };
  return { cls: 'mr-tag-consensus', label: 'Strong Crowd View' };
}

function usdEffectPlainMeta(eff) {
  if (eff === 'HAWKISH_USD') return { cls: 'mr-usd-up', label: 'Lifts USD' };
  if (eff === 'DOVISH_USD') return { cls: 'mr-usd-down', label: 'Weakens USD' };
  return { cls: 'mr-usd-flat', label: 'Neutral' };
}

export function renderMacroAiBeaconPill(rawModel, { compact = false } = {}) {
  const model = normalizeMacroRadar(rawModel);
  const usage = model.aiUsage;
  const isUsing = Boolean(usage.activelyUsing && model.enabled && model.fresh);
  const isReady = Boolean(!isUsing && model.enabled && model.fresh);
  const stateKey = isUsing ? 'active' : (isReady ? 'ready' : 'standby');
  const stateCls = isUsing ? 'is-using' : (isReady ? 'is-ready' : 'is-standby');
  const dotCls = isUsing ? 'is-blinking' : (isReady ? 'is-idle' : 'is-off');
  const titleAttr = esc(usage.lastUsageSummary);
  if (compact) {
    const label = isUsing
      ? 'AI USING KALSHI / POLY'
      : (isReady ? 'KALSHI / POLY: READY' : 'KALSHI / POLY: STANDBY');
    return `<div class="live-feed-mr-pill ${stateCls}" data-mr-top-beacon="${stateKey}" title="${titleAttr}"><span class="mr-beacon-dot ${dotCls}" aria-hidden="true"></span><span>${label}</span></div>`;
  }
  const label = isUsing
    ? 'AI USING KALSHI &amp; POLYMARKET'
    : (isReady ? 'AI RADAR READY' : 'AI RADAR STANDBY');
  return `<span class="mr-pill mr-beacon-pill ${stateCls}" data-mr-ai-beacon="${stateKey}" title="${titleAttr}"><span class="mr-beacon-dot ${dotCls}" aria-hidden="true"></span><span>${label}</span></span>`;
}

function sourceStatusClass(status) {
  if (status === 'LIVE') return 'mr-src-live';
  if (status === 'OFFLINE') return 'mr-src-offline';
  return 'mr-src-standby';
}

function renderMacroRadarZones(model) {
  const badge = weatherBadgeMeta(model.weatherLevel);
  const modeCls = model.shadowMode ? 'mr-mode-shadow' : 'mr-mode-active';
  const modeLabel = model.shadowMode ? 'SHADOW MODE (Observe Only)' : 'ACTIVE GUARD (Auto-Shield)';
  const canControl = Boolean(model.ownerControlsAllowed);
  const disabledAttr = canControl ? '' : ' disabled';
  const nextMode = model.shadowMode ? 'ACTIVE_GUARD' : 'SHADOW';
  const nextModeLabel = model.shadowMode ? 'Turn On Active Guard' : 'Return to Shadow Mode';
  const nextEnabled = !model.enabled;
  const nextEnabledLabel = model.enabled ? 'Pause Radar' : 'Resume Radar';

  const kSrc = model.sources.kalshi;
  const pSrc = model.sources.polymarket;
  const ageText = model.ageSeconds !== null ? `${model.ageSeconds}s ago` : 'awaiting first read';

  const beaconPillHtml = renderMacroAiBeaconPill(model, { compact: false });
  const usage = model.aiUsage;
  const isUsing = Boolean(usage.activelyUsing && model.enabled && model.fresh);
  const beaconStripCls = isUsing ? 'is-using' : (model.enabled && model.fresh ? 'is-ready' : 'is-standby');
  const beaconDotCls = isUsing ? 'is-blinking' : (model.enabled && model.fresh ? 'is-idle' : 'is-off');
  const beaconPrefix = isUsing ? 'LIVE AI ANALYSIS:' : 'AI RADAR STATUS:';
  const usageStatsText = `${usage.totalUses} AI uses (${usage.promptInjectionsCount} model prompts · ${usage.explainerReadsCount} Voice Explainer reads)`;

  const headerBadgesHtml = `<div class="mr-header-badges">
    ${beaconPillHtml}
    <span class="mr-pill ${badge.cls}" data-mr-weather="${esc(model.weatherLevel)}">${esc(badge.label)}</span>
    <span class="mr-pill ${modeCls}" data-mr-mode="${esc(model.enforcementMode)}">${esc(modeLabel)}</span>
  </div>`;

  const aiUsageStripHtml = `<div class="mr-ai-usage-strip ${beaconStripCls}" data-mr-usage-state="${isUsing ? 'active' : 'idle'}">
    <div class="mr-ai-usage-left">
      <span class="mr-beacon-dot ${beaconDotCls}" aria-hidden="true"></span>
      <strong>${beaconPrefix}</strong>
      <span>${esc(usage.lastUsageSummary)}</span>
    </div>
    <span class="mr-ai-usage-count">${esc(usageStatsText)}</span>
  </div>`;

  const summaryHtml = `<p class="mr-summary-line">${esc(model.weatherSummary)}</p>
  <div class="mr-kpi-grid">
    <div class="mr-kpi-card">
      <span class="mr-kpi-label">Weather Advice</span>
      <strong class="mr-kpi-value">${esc(advisoryPlainText(model.advisoryAction))}</strong>
      <span class="mr-kpi-sub">${model.shadowMode ? 'Shadow mode: logging only, trades unchanged' : 'Active Guard: auto-caps risk on storms'}</span>
    </div>
    <div class="mr-kpi-card">
      <span class="mr-kpi-label">Big-Picture Dollar &amp; Mood</span>
      <strong class="mr-kpi-value">${esc(usdBiasPlainText(model.usdBias))}</strong>
      <span class="mr-kpi-sub">Market mood: ${esc(sentimentPlainText(model.riskSentiment))}</span>
    </div>
    <div class="mr-kpi-card">
      <span class="mr-kpi-label">Surprise Shock Radar (15m)</span>
      <strong class="mr-kpi-value">${esc(model.maxOddsJumpPct)}% max move</strong>
      <span class="mr-kpi-sub">Storm at ${esc(model.shockThresholdPct)}% · Pause at ${esc(model.severeShockThresholdPct)}% · ${model.coinFlipCount} split odds</span>
    </div>
    <div class="mr-kpi-card">
      <span class="mr-kpi-label">Shadow Scorecard</span>
      <strong class="mr-kpi-value">${model.shadowStats.proposalsObserved} trade ideas watched</strong>
      <span class="mr-kpi-sub">Would pause: ${model.shadowStats.wouldPauseCount} · Would lower size: ${model.shadowStats.wouldThrottleCount} · With USD: ${model.shadowStats.alignedWithUsdBias} / Against: ${model.shadowStats.againstUsdBias}</span>
    </div>
  </div>`;

  const controlsHtml = `<div class="mr-control-bar">
    <div class="mr-feed-pills">
      <span class="mr-feed-pill ${sourceStatusClass(kSrc.status)}">Kalshi: ${esc(kSrc.status)} (${kSrc.contractCount})</span>
      <span class="mr-feed-pill ${sourceStatusClass(pSrc.status)}">Polymarket: ${esc(pSrc.status)} (${pSrc.contractCount})</span>
      <span class="mr-feed-age">Last check: ${esc(ageText)}</span>
    </div>
    <div class="mr-owner-actions">
      <button type="button" class="button mr-btn-mode" data-mr-action="SET_MODE" data-mr-value="${esc(nextMode)}"${disabledAttr}>${esc(nextModeLabel)}</button>
      <button type="button" class="button" data-mr-action="SET_ENABLED" data-mr-value="${nextEnabled ? 'true' : 'false'}"${disabledAttr}>${esc(nextEnabledLabel)}</button>
      <button type="button" class="button" data-mr-action="REFRESH_NOW"${disabledAttr}>Refresh Odds</button>
      ${canControl ? '' : '<span class="mr-owner-hint">Owner Key Required to change radar mode</span>'}
    </div>
  </div>`;

  let tableHtml = '<p class="quiet-note">Waiting for live Kalshi and Polymarket public macro contracts...</p>';
  if (model.contracts.length > 0) {
    const rows = model.contracts.map((c) => {
      const cMeta = consensusPlainMeta(c.consensusTag);
      const uMeta = usdEffectPlainMeta(c.usdEffect);
      const jumpNum = Number(c.jump15mPct);
      const jumpPrefix = Number.isFinite(jumpNum) && jumpNum > 0 ? '+' : '';
      const jumpCls = c.shockFlag ? 'mr-jump-shock' : 'mr-jump-calm';
      const srcCls = c.source === 'POLYMARKET' ? 'mr-src-poly' : 'mr-src-kalshi';
      return `<tr class="mr-row${c.shockFlag ? ' mr-row-shock' : ''}">
        <td><span class="mr-venue-tag ${srcCls}">${esc(c.source)}</span></td>
        <td class="mr-cat-cell">${esc(categoryPlainText(c.category))}</td>
        <td class="mr-title-cell">${esc(c.title)}</td>
        <td class="mr-num-cell"><strong>${esc(c.yesPct)}%</strong></td>
        <td class="mr-num-cell ${jumpCls}">${esc(jumpPrefix)}${esc(c.jump15mPct)}%</td>
        <td><span class="mr-mini-tag ${cMeta.cls}">${esc(cMeta.label)}</span></td>
        <td><span class="mr-mini-tag ${uMeta.cls}">${esc(uMeta.label)}</span></td>
      </tr>`;
    }).join('');
    tableHtml = `<div class="mr-table-wrap"><table class="mr-table" aria-label="Live Kalshi and Polymarket macro odds">
      <thead><tr>
        <th>Source</th><th>Topic</th><th>Economic Event Question</th><th>Crowd Odds (YES)</th><th>15m Move</th><th>Crowd Mood</th><th>Dollar Impact</th>
      </tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`;
  }

  return { headerBadgesHtml, aiUsageStripHtml, summaryHtml, controlsHtml, tableHtml };
}

export function renderMacroWeatherRadarPanel(rawModel) {
  const model = normalizeMacroRadar(rawModel);
  const zones = renderMacroRadarZones(model);
  return `<section class="panel macro-radar-panel" data-macro-radar="true" aria-labelledby="macro-radar-title">
    <div class="section-heading">
      <div>
        <p class="eyebrow">PHASE 1 · READ-ONLY WEATHER RADAR · $0.00 TRADING RISK</p>
        <h2 id="macro-radar-title">Macro Weather Radar (Kalshi &amp; Polymarket)</h2>
      </div>
      <div data-mr-slot="header-badges">${zones.headerBadgesHtml}</div>
    </div>
    <div data-mr-slot="ai-usage">${zones.aiUsageStripHtml}</div>
    <div data-mr-slot="summary">${zones.summaryHtml}</div>
    <div data-mr-slot="controls">${zones.controlsHtml}</div>
    <div data-mr-slot="contracts">${zones.tableHtml}</div>
    <p class="quiet-note">Strictly read-only public odds feed (zero Kalshi/Polymarket trading keys, zero bets placed). Helps AI Discretion spot sudden news shocks, 50/50 split events, and big-picture U.S. dollar shifts.</p>
  </section>`;
}

export function patchMacroWeatherRadarPanelInPlace(panelEl, rawModel) {
  if (!panelEl || typeof panelEl.querySelector !== 'function') return;
  const doc = panelEl.ownerDocument;
  if (!doc || typeof DOMParser === 'undefined') return;
  const model = normalizeMacroRadar(rawModel);
  const zones = renderMacroRadarZones(model);
  const parser = new DOMParser();

  const slotMap = [
    ['header-badges', zones.headerBadgesHtml],
    ['ai-usage', zones.aiUsageStripHtml],
    ['summary', zones.summaryHtml],
    ['controls', zones.controlsHtml],
    ['contracts', zones.tableHtml],
  ];
  for (const [slotName, htmlFragment] of slotMap) {
    const slotNode = panelEl.querySelector(`[data-mr-slot="${slotName}"]`);
    if (!slotNode) continue;
    const parsed = parser.parseFromString(`<body>${htmlFragment}</body>`, 'text/html');
    slotNode.replaceChildren(...Array.from(parsed.body.childNodes).map((n) => doc.importNode(n, true)));
  }
}

export const MACRO_RADAR_CSS_SNIPPET = `
/* Phase 1 Read-Only Kalshi & Polymarket Macro Weather Radar */
.macro-radar-panel {
  margin-top: 1.25rem;
}
.mr-header-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  align-items: center;
}
.mr-pill {
  display: inline-flex;
  align-items: center;
  padding: 0.25rem 0.65rem;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  border: 1px solid rgba(255, 255, 255, 0.14);
}
.mr-badge-clear { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.42); }
.mr-badge-watch { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border-color: rgba(245, 158, 11, 0.45); }
.mr-badge-storm { background: rgba(249, 115, 22, 0.2); color: #fdba74; border-color: rgba(249, 115, 22, 0.52); }
.mr-badge-severe { background: rgba(239, 68, 68, 0.22); color: #fca5a5; border-color: rgba(239, 68, 68, 0.6); }
.mr-mode-shadow { background: rgba(56, 189, 248, 0.14); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.38); }
.mr-mode-active { background: rgba(168, 85, 247, 0.2); color: #d8b4fe; border-color: rgba(168, 85, 247, 0.48); }
.mr-summary-line {
  margin: 0.55rem 0 0.85rem;
  font-size: 0.94rem;
  color: var(--ink, #e5e7eb);
}
.mr-kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.7rem;
  margin-bottom: 0.9rem;
}
.mr-kpi-card {
  background: rgba(255, 255, 255, 0.03);
  border: 1px solid rgba(255, 255, 255, 0.09);
  border-radius: 0.65rem;
  padding: 0.7rem 0.85rem;
  display: flex;
  flex-direction: column;
  gap: 0.22rem;
}
.mr-kpi-label {
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  opacity: 0.72;
}
.mr-kpi-value {
  font-size: 0.98rem;
  line-height: 1.25;
}
.mr-kpi-sub {
  font-size: 0.76rem;
  opacity: 0.75;
}
.mr-control-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.65rem;
  margin-bottom: 0.85rem;
  padding: 0.55rem 0.75rem;
  border-radius: 0.55rem;
  background: rgba(255, 255, 255, 0.025);
  border: 1px solid rgba(255, 255, 255, 0.08);
}
.mr-feed-pills, .mr-owner-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
}
.mr-feed-pill {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 0.18rem 0.55rem;
  border-radius: 999px;
}
.mr-src-live { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; }
.mr-src-offline { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }
.mr-src-standby { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; }
.mr-feed-age, .mr-owner-hint {
  font-size: 0.74rem;
  opacity: 0.72;
}
.mr-table-wrap {
  overflow-x: auto;
  margin-bottom: 0.65rem;
}
.mr-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.82rem;
}
.mr-table th, .mr-table td {
  text-align: left;
  padding: 0.48rem 0.55rem;
  border-bottom: 1px solid rgba(255, 255, 255, 0.07);
}
.mr-table th {
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  opacity: 0.7;
}
.mr-row-shock { background: rgba(249, 115, 22, 0.1); }
.mr-venue-tag, .mr-mini-tag {
  display: inline-block;
  font-size: 0.69rem;
  font-weight: 700;
  padding: 0.14rem 0.45rem;
  border-radius: 0.35rem;
  white-space: nowrap;
}
.mr-src-kalshi { background: rgba(16, 185, 129, 0.18); color: #6ee7b7; }
.mr-src-poly { background: rgba(59, 130, 246, 0.2); color: #93c5fd; }
.mr-tag-coinflip { background: rgba(245, 158, 11, 0.22); color: #fcd34d; }
.mr-tag-elevated { background: rgba(148, 163, 184, 0.18); color: #e2e8f0; }
.mr-tag-consensus { background: rgba(16, 185, 129, 0.14); color: #a7f3d0; }
.mr-usd-up { background: rgba(34, 197, 94, 0.16); color: #86efac; }
.mr-usd-down { background: rgba(248, 113, 113, 0.16); color: #fca5a5; }
.mr-usd-flat { background: rgba(148, 163, 184, 0.14); color: #cbd5e1; }
.mr-num-cell { white-space: nowrap; font-variant-numeric: tabular-nums; }
.mr-jump-shock { color: #fb923c; font-weight: 700; }
.mr-jump-calm { opacity: 0.8; }
/* Blinking AI-Using-Kalshi/Polymarket Indicator Beacon */
@keyframes mrAiBeaconBlink {
  0%, 100% {
    opacity: 1;
    transform: scale(1);
    box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.85), 0 0 10px rgba(52, 211, 153, 0.9);
  }
  50% {
    opacity: 0.35;
    transform: scale(0.86);
    box-shadow: 0 0 0 7px rgba(52, 211, 153, 0), 0 0 4px rgba(52, 211, 153, 0.35);
  }
}
.mr-beacon-dot {
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 50%;
  flex-shrink: 0;
}
.mr-beacon-dot.is-blinking {
  background: #34d399;
  animation: mrAiBeaconBlink 1.15s ease-in-out infinite;
}
.mr-beacon-dot.is-idle {
  background: #38bdf8;
  box-shadow: 0 0 6px rgba(56, 189, 248, 0.45);
}
.mr-beacon-dot.is-off {
  background: #64748b;
  opacity: 0.65;
}
.mr-beacon-pill {
  gap: 0.45rem;
}
.mr-beacon-pill.is-using {
  background: rgba(16, 185, 129, 0.22);
  color: #6ee7b7;
  border-color: rgba(52, 211, 153, 0.65);
}
.mr-beacon-pill.is-ready {
  background: rgba(56, 189, 248, 0.14);
  color: #7dd3fc;
  border-color: rgba(56, 189, 248, 0.36);
}
.mr-beacon-pill.is-standby {
  background: rgba(148, 163, 184, 0.14);
  color: #cbd5e1;
  border-color: rgba(148, 163, 184, 0.28);
}
.mr-ai-usage-strip {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.55rem;
  margin-top: 0.5rem;
  padding: 0.5rem 0.75rem;
  border-radius: 0.55rem;
  font-size: 0.8rem;
  border: 1px solid rgba(255, 255, 255, 0.09);
  background: rgba(255, 255, 255, 0.03);
}
.mr-ai-usage-strip.is-using {
  border-color: rgba(52, 211, 153, 0.55);
  background: rgba(16, 185, 129, 0.12);
}
.mr-ai-usage-left {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
}
.mr-ai-usage-count {
  font-size: 0.74rem;
  opacity: 0.8;
  white-space: nowrap;
}
.live-feed-mr-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.42rem;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  border: 1px solid var(--line, rgba(96, 165, 250, 0.25));
  color: var(--muted, #8fa3bf);
  font-size: 0.74rem;
  font-weight: 700;
  white-space: nowrap;
}
.live-feed-mr-pill.is-using {
  border-color: rgba(52, 211, 153, 0.65);
  background: rgba(16, 185, 129, 0.16);
  color: #6ee7b7;
}
.live-feed-mr-pill.is-ready {
  border-color: rgba(56, 189, 248, 0.4);
  color: #7dd3fc;
}
@media (prefers-reduced-motion: reduce) {
  .mr-beacon-dot.is-blinking {
    animation: none;
    box-shadow: 0 0 0 3px rgba(52, 211, 153, 0.45);
  }
}
`;
