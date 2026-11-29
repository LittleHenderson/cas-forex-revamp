import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  MACRO_RADAR_SCHEMA,
  STATIC_MACRO_RADAR,
  normalizeMacroRadar,
  resolveCockpitMacroRadar,
  renderMacroWeatherRadarPanel,
  renderMacroAiBeaconPill,
} from '../../ui/src/macro-radar-panel.mjs';
import { renderLiveFeedStrip } from '../../ui/src/tactical-hud.mjs';
import { renderApp } from '../../ui/src/render.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');

test('PR #53: STATIC_MACRO_RADAR defaults safely to read-only SHADOW mode', () => {
  assert.equal(STATIC_MACRO_RADAR.schema, MACRO_RADAR_SCHEMA);
  assert.equal(STATIC_MACRO_RADAR.readOnly, true);
  assert.equal(STATIC_MACRO_RADAR.enforcementMode, 'SHADOW');
  assert.equal(STATIC_MACRO_RADAR.shadowMode, true);
  assert.equal(STATIC_MACRO_RADAR.ownerControlsAllowed, false);
  assert.equal(STATIC_MACRO_RADAR.weatherLevel, 'CLEAR');
});

test('PR #53: normalizeMacroRadar parses snake_case API payload including STORM and contracts', () => {
  const norm = normalizeMacroRadar({
    schema: MACRO_RADAR_SCHEMA,
    read_only: true,
    enabled: true,
    enforcement_mode: 'ACTIVE_GUARD',
    shadow_mode: false,
    fresh: true,
    observed_at: '2026-11-28T20:00:00Z',
    age_seconds: 12,
    refresh_count: 5,
    owner_controls_allowed: true,
    sources: {
      kalshi: { status: 'LIVE', contract_count: 7, last_error: null },
      polymarket: { status: 'LIVE', contract_count: 4, last_error: null },
    },
    weather_level: 'STORM',
    weather_summary: 'Surprise odds jump (12.50% in 15 min) — advise Safe 0.20% risk.',
    advisory_action: 'DIAL_SAFE_020',
    recommended_risk_cap_bps: 20,
    uncertainty_level: 'COIN_FLIP',
    uncertainty_score: '0.94',
    coin_flip_count: 1,
    shock_active: true,
    max_odds_jump_pct: '12.50',
    shock_threshold_pct: '10.00',
    severe_shock_threshold_pct: '15.00',
    shock_events: [],
    usd_bias: 'BULLISH_USD',
    risk_sentiment: 'RISK_OFF',
    shadow_stats: {
      proposals_observed: 14,
      would_pause_count: 1,
      would_throttle_count: 4,
      aligned_with_usd_bias: 9,
      against_usd_bias: 3,
    },
    contracts: [
      {
        source: 'KALSHI',
        contract_id: 'KXFEDDECISION-26DEC-H25',
        category: 'FED_RATE',
        title: 'Will the Federal Reserve Hike rates by 25bps at their December 2026 meeting?',
        yes_prob: '0.9350',
        yes_pct: '93.50',
        jump_15m_pct: '12.50',
        shock_flag: true,
        consensus_tag: 'CONSENSUS',
        usd_effect: 'HAWKISH_USD',
        spread_pct: '1.00',
        volume_usd: '450000.00',
        close_time: '2026-12-09T18:59:00Z',
      },
      {
        source: 'POLYMARKET',
        contract_id: 'fed-dec-2026-hike-25',
        category: 'FED_RATE',
        title: 'Will the Fed increase interest rates by 25 bps after the December 2026 meeting?',
        yes_prob: '0.9450',
        yes_pct: '94.50',
        jump_15m_pct: '-0.50',
        shock_flag: false,
        consensus_tag: 'CONSENSUS',
        usd_effect: 'HAWKISH_USD',
        spread_pct: null,
        volume_usd: '122815.00',
        close_time: '2026-12-10T00:00:00Z',
      },
    ],
  });

  assert.equal(norm.enforcementMode, 'ACTIVE_GUARD');
  assert.equal(norm.shadowMode, false);
  assert.equal(norm.weatherLevel, 'STORM');
  assert.equal(norm.recommendedRiskCapBps, 20);
  assert.equal(norm.usdBias, 'BULLISH_USD');
  assert.equal(norm.shadowStats.proposalsObserved, 14);
  assert.equal(norm.contracts.length, 2);
  assert.equal(norm.contracts[0].source, 'KALSHI');
  assert.equal(norm.contracts[1].source, 'POLYMARKET');

  const html = renderMacroWeatherRadarPanel(norm);
  assert.match(html, /STORM · SAFE 0\.20%/);
  assert.match(html, /ACTIVE GUARD \(Auto-Shield\)/);
  assert.match(html, /Stronger U\.S\. Dollar/);
  assert.match(html, /14 trade ideas watched/);
  assert.match(html, /KALSHI/);
  assert.match(html, /POLYMARKET/);
  assert.match(html, /93\.50%/);
  assert.match(html, /\+12\.50%/);
  assert.match(html, /Return to Shadow Mode/);
  assert.doesNotMatch(html, /Owner Key Required/);
  assert.doesNotMatch(html, /\sstyle=/i);
});

test('PR #53: paired devices see disabled controls + Owner Key Required hint and XSS is escaped', () => {
  const html = renderMacroWeatherRadarPanel({
    owner_controls_allowed: false,
    weather_summary: '<script>alert(1)</script>Storm check',
    contracts: [
      {
        source: 'KALSHI',
        contract_id: 'XSS-1',
        category: 'FED_RATE',
        title: 'Will <img src=x onerror=alert(2)> happen?',
        yes_prob: '0.5000',
        yes_pct: '50.00',
        jump_15m_pct: '0.00',
        shock_flag: false,
        consensus_tag: 'COIN_FLIP',
        usd_effect: 'NEUTRAL',
      },
    ],
  });
  assert.doesNotMatch(html, /<script>/i);
  assert.doesNotMatch(html, /<img\s/i);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /Owner Key Required/);
  assert.match(html, /data-mr-action="SET_MODE"[^>]*disabled/);
  assert.match(html, /50\/50 Split/);
});

test('PR #53: resolveCockpitMacroRadar integrates into renderApp and UI files obey strict CSP / LF hygiene', () => {
  const state = {
    route: 'operate',
    loading: false,
    ownerControlsAllowed: true,
    macroRadar: {
      ...STATIC_MACRO_RADAR,
      weather_level: 'WATCH',
      usd_bias: 'BEARISH_USD',
      owner_controls_allowed: true,
    },
  };
  const resolved = resolveCockpitMacroRadar(state);
  assert.equal(resolved.weatherLevel, 'WATCH');
  assert.equal(resolved.usdBias, 'BEARISH_USD');

  const panelPath = path.join(repoRoot, 'ui/src/macro-radar-panel.mjs');
  const raw = fs.readFileSync(panelPath);
  assert.equal(raw.includes(0x0d), false, 'macro-radar-panel.mjs must be LF-only (0 CR)');
  assert.equal(raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf, false, 'no UTF-8 BOM');
  const txt = raw.toString('utf8');
  assert.doesNotMatch(txt, /\binnerHTML\b|\bouterHTML\b/);
  assert.doesNotMatch(txt, /\blocalStorage\b|\bsessionStorage\b/);
  assert.doesNotMatch(txt, /\sstyle=/i);

  const appTxt = fs.readFileSync(path.join(repoRoot, 'ui/src/app.mjs'), 'utf8');
  assert.match(appTxt, /eventName === 'macro_radar'/);
  assert.match(appTxt, /\/api\/macro-radar/);
  assert.match(appTxt, /data-mr-action|dataset\.mrAction/);
  assert.equal(typeof renderApp, 'function');
});

test('PR #56: blinking light indicator lights up ONLY when AI is actively using Kalshi & Polymarket', () => {
  const activePayload = {
    enabled: true,
    fresh: true,
    weather_level: 'CLEAR',
    usd_bias: 'BULLISH_USD',
    ai_usage: {
      actively_using: true,
      active_window_seconds: 45,
      total_uses: 11,
      prompt_injections_count: 4,
      explainer_reads_count: 2,
      last_used_at: '2026-11-29T09:00:05Z',
      seconds_since_last_use: 3,
      last_usage_kind: 'AI_MODEL_ANALYSIS',
      last_usage_symbol: 'EURUSD',
      last_usage_summary: 'AI actively using Kalshi & Polymarket (AI model decision prompt on EURUSD, 3s ago).',
    },
  };
  const panelActive = renderMacroWeatherRadarPanel(activePayload);
  assert.match(panelActive, /data-mr-ai-beacon="active"/);
  assert.match(panelActive, /mr-beacon-dot is-blinking/);
  assert.match(panelActive, /AI USING KALSHI &amp; POLYMARKET/);
  assert.match(panelActive, /11 AI uses \(4 model prompts · 2 Voice Explainer reads\)/);
  assert.doesNotMatch(panelActive, /\sstyle=/i);

  const topStripActive = renderLiveFeedStrip({ macroRadar: activePayload });
  assert.match(topStripActive, /data-mr-top-beacon="active"/);
  assert.match(topStripActive, /mr-beacon-dot is-blinking/);
  assert.match(topStripActive, /AI USING KALSHI \/ POLY/);

  // Idle / ready state must NOT blink
  const readyPayload = {
    ...activePayload,
    ai_usage: {
      ...activePayload.ai_usage,
      actively_using: false,
      seconds_since_last_use: 90,
      last_usage_summary: 'Standing by <script>xss()</script> — last AI use was 90s ago.',
    },
  };
  const panelReady = renderMacroWeatherRadarPanel(readyPayload);
  assert.match(panelReady, /data-mr-ai-beacon="ready"/);
  assert.doesNotMatch(panelReady, /is-blinking/);
  assert.doesNotMatch(panelReady, /<script>/i);

  const topStripReady = renderLiveFeedStrip({ macroRadar: readyPayload });
  assert.match(topStripReady, /data-mr-top-beacon="ready"/);
  assert.doesNotMatch(topStripReady, /is-blinking/);

  const compactOff = renderMacroAiBeaconPill({ enabled: false, fresh: false, ai_usage: { actively_using: true } }, { compact: true });
  assert.match(compactOff, /data-mr-top-beacon="standby"/);
  assert.doesNotMatch(compactOff, /is-blinking/);
});
