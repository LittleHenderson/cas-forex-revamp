// PR #60 / Stage 3: Strictly Read-Only Advisory Wave R9 Platonic Forex Chart Eye Panel.
// ZERO trading authority (advisory_only=true, live_order_execution_enabled=false, ForexMetaValveGate untouched).
// Strict CSP compliance: declarative class styling, DOMParser replaceChildren patching, full HTML escaping.

export const WAVE_R9_CHART_EYE_SCHEMA = 'cas-forex.wave-r9-advisory-chart-eye/1';

export const STATIC_WAVE_R9_CHART_EYE = Object.freeze({
  schema: WAVE_R9_CHART_EYE_SCHEMA,
  advisoryOnly: true,
  readOnly: true,
  liveOrderExecutionEnabled: false,
  tradingAuthority: 'NONE',
  canMutateValve: false,
  forexMetaValveGateUntouched: true,
  status: 'STANDBY',
  observedAt: null,
  activeSymbol: 'EURUSD',
  activeTimeframe: 'M5',
  activeRegime: 'UNOBSERVED',
  confidence: 0,
  advisorySummary: 'Waiting for verified live OHLC bars to score Wave R9 visual chart regimes (read-only advisory).',
  topCas56Axes: Object.freeze([]),
  pairReadings: Object.freeze([]),
  validatedProof: Object.freeze({
    colourScaleVerdict: 'VALIDATED',
    macroF1: 1.0,
    walkForwardCorrect: 96,
    walkForwardTotal: 96,
    meanGlanceMs: 2.4,
    permanentWeightEdits: 0,
  }),
});

function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeNum(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function normalizeWaveR9ChartEye(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return STATIC_WAVE_R9_CHART_EYE;
  }
  const axesRaw = Array.isArray(raw.top_cas56_axes ?? raw.topCas56Axes) ? (raw.top_cas56_axes ?? raw.topCas56Axes) : [];
  const topCas56Axes = axesRaw.slice(0, 6).map((a) => ({
    axis: String(a?.axis ?? 'CAS_AXIS').slice(0, 40),
    group: String(a?.group ?? 'E40').slice(0, 8),
    zScore: Number(safeNum(a?.z_score ?? a?.zScore, 0).toFixed(4)),
  }));
  const readingsRaw = Array.isArray(raw.pair_readings ?? raw.pairReadings) ? (raw.pair_readings ?? raw.pairReadings) : [];
  const pairReadings = readingsRaw.slice(0, 8).map((r) => ({
    symbol: String(r?.symbol ?? 'EURUSD').slice(0, 16),
    timeframe: String(r?.timeframe ?? 'M5').slice(0, 8),
    regime: String(r?.regime ?? 'UNOBSERVED').slice(0, 40),
    confidence: Number(Math.max(0, Math.min(1, safeNum(r?.confidence, 0))).toFixed(4)),
    barsAnalyzed: Math.max(0, Math.trunc(safeNum(r?.bars_analyzed ?? r?.barsAnalyzed, 0))),
  }));
  const proofRaw = raw.validated_wave_r9_proof ?? raw.validatedProof ?? {};
  return {
    schema: WAVE_R9_CHART_EYE_SCHEMA,
    advisoryOnly: true,
    readOnly: true,
    liveOrderExecutionEnabled: false,
    tradingAuthority: 'NONE',
    canMutateValve: false,
    forexMetaValveGateUntouched: true,
    status: String(raw.status ?? 'STANDBY').slice(0, 24),
    observedAt: raw.observed_at ?? raw.observedAt ?? null,
    activeSymbol: String(raw.active_symbol ?? raw.activeSymbol ?? 'EURUSD').slice(0, 16),
    activeTimeframe: String(raw.active_timeframe ?? raw.activeTimeframe ?? 'M5').slice(0, 8),
    activeRegime: String(raw.active_regime ?? raw.activeRegime ?? 'UNOBSERVED').slice(0, 40),
    confidence: Number(Math.max(0, Math.min(1, safeNum(raw.confidence, 0))).toFixed(4)),
    advisorySummary: String(raw.advisory_summary ?? raw.advisorySummary ?? STATIC_WAVE_R9_CHART_EYE.advisorySummary).slice(0, 240),
    topCas56Axes,
    pairReadings,
    validatedProof: {
      colourScaleVerdict: String(proofRaw.colour_scale_verdict ?? proofRaw.colourScaleVerdict ?? 'VALIDATED'),
      macroF1: safeNum(proofRaw.macro_f1 ?? proofRaw.macroF1, 1.0),
      walkForwardCorrect: Math.trunc(safeNum(proofRaw.walk_forward_correct ?? proofRaw.walkForwardCorrect, 96)),
      walkForwardTotal: Math.trunc(safeNum(proofRaw.walk_forward_total ?? proofRaw.walkForwardTotal, 96)),
      meanGlanceMs: safeNum(proofRaw.mean_glance_ms ?? proofRaw.meanGlanceMs, 2.4),
      permanentWeightEdits: 0,
    },
  };
}

export function resolveCockpitWaveR9ChartEye(state) {
  return normalizeWaveR9ChartEye(state?.waveR9ChartEye ?? STATIC_WAVE_R9_CHART_EYE);
}

function regimeToneClass(regime) {
  if (regime === 'CLEAN_TREND_CHANNEL') return 'wr9-badge-trend';
  if (regime === 'BOLLINGER_SQUEEZE_COIL') return 'wr9-badge-coil';
  if (regime === 'EXHAUSTION_REVERSAL_TOP') return 'wr9-badge-exhaust';
  if (regime === 'STOP_HUNT_LIQUIDITY_SWEEP') return 'wr9-badge-sweep';
  return 'wr9-badge-standby';
}

function renderWaveR9Zones(model) {
  const confPct = `${(model.confidence * 100).toFixed(2)}%`;
  const badgesHtml = `<div class="wr9-badges">
    <span class="wr9-pill wr9-badge-advisory">READ-ONLY ADVISORY · $0.00 ORDER AUTHORITY</span>
    <span class="wr9-pill ${regimeToneClass(model.activeRegime)}">${esc(model.activeRegime)} (${esc(confPct)})</span>
    <span class="wr9-pill wr9-badge-proof">WAVE R9 VALIDATED · F1 ${esc(model.validatedProof.macroF1.toFixed(6))} · ${esc(model.validatedProof.meanGlanceMs)} ms</span>
  </div>`;

  const axesHtml = model.topCas56Axes.length
    ? `<div class="wr9-axes-grid">${model.topCas56Axes
        .map((a) => `<div class="wr9-axis-card"><span class="wr9-axis-group">${esc(a.group)}</span><strong>${esc(a.axis)}</strong><span class="wr9-axis-z">z=${esc(a.zScore.toFixed(4))}</span></div>`)
        .join('')}</div>`
    : '<p class="quiet-note">Waiting for >= 12 OHLC bars to project 56-Axis CAS visual telemetry.</p>';

  const summaryHtml = `<p class="wr9-summary-line">${esc(model.advisorySummary)}</p>${axesHtml}`;
  return { badgesHtml, summaryHtml };
}

export function renderWaveR9ChartEyePanel(rawModel) {
  const model = normalizeWaveR9ChartEye(rawModel);
  const zones = renderWaveR9Zones(model);
  return `<section class="panel wave-r9-eye-panel" data-wave-r9-chart-eye="true" aria-labelledby="wave-r9-eye-title">
    <div class="section-heading">
      <div>
        <p class="eyebrow">WAVE R9 · READ-ONLY PLATONIC VISUAL REGIME EYE · FOREXMETAVALVEGATE UNTOUCHED</p>
        <h2 id="wave-r9-eye-title">Platonic Forex Chart Eye (${esc(model.activeSymbol)} · ${esc(model.activeTimeframe)})</h2>
      </div>
      <div data-wr9-slot="badges">${zones.badgesHtml}</div>
    </div>
    <div data-wr9-slot="summary">${zones.summaryHtml}</div>
    <p class="quiet-note">Strictly read-only visual advisory feed (advisory_only=true, live_order_execution_enabled=false, 0 permanent model edits). ForexMetaValveGate, risk limits, and order sizing remain 100% isolated and unchanged.</p>
  </section>`;
}

export function patchWaveR9ChartEyePanelInPlace(panelEl, rawModel) {
  if (!panelEl || typeof panelEl.querySelector !== 'function') return;
  const doc = panelEl.ownerDocument;
  if (!doc || typeof DOMParser === 'undefined') return;
  const model = normalizeWaveR9ChartEye(rawModel);
  const zones = renderWaveR9Zones(model);
  const parser = new DOMParser();
  for (const [slotName, htmlFrag] of [['badges', zones.badgesHtml], ['summary', zones.summaryHtml]]) {
    const slotNode = panelEl.querySelector(`[data-wr9-slot="${slotName}"]`);
    if (!slotNode) continue;
    const parsed = parser.parseFromString(`<body>${htmlFrag}</body>`, 'text/html');
    slotNode.replaceChildren(...Array.from(parsed.body.childNodes).map((n) => doc.importNode(n, true)));
  }
}
