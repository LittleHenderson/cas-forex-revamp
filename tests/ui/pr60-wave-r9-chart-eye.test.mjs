import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  WAVE_R9_CHART_EYE_SCHEMA,
  STATIC_WAVE_R9_CHART_EYE,
  normalizeWaveR9ChartEye,
  renderWaveR9ChartEyePanel,
} from '../../ui/src/wave-r9-chart-eye-panel.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');

test('PR #60: Wave R9 panel hard-locks read-only advisory flags and zero order authority', () => {
  assert.equal(STATIC_WAVE_R9_CHART_EYE.schema, WAVE_R9_CHART_EYE_SCHEMA);
  assert.equal(STATIC_WAVE_R9_CHART_EYE.advisoryOnly, true);
  assert.equal(STATIC_WAVE_R9_CHART_EYE.liveOrderExecutionEnabled, false);
  assert.equal(STATIC_WAVE_R9_CHART_EYE.tradingAuthority, 'NONE');
  assert.equal(STATIC_WAVE_R9_CHART_EYE.forexMetaValveGateUntouched, true);

  const norm = normalizeWaveR9ChartEye({
    advisory_only: false,
    live_order_execution_enabled: true,
    active_symbol: 'EURUSD',
    active_regime: 'STOP_HUNT_LIQUIDITY_SWEEP',
    confidence: 0.9412,
    advisory_summary: '<script>alert(1)</script> sweep detected',
    top_cas56_axes: [{ axis: 'A3_LIQUIDITY_TRAP_SWEEP', group: 'E40', z_score: 2.125 }],
  });
  assert.equal(norm.advisoryOnly, true);
  assert.equal(norm.liveOrderExecutionEnabled, false);
  assert.equal(norm.activeRegime, 'STOP_HUNT_LIQUIDITY_SWEEP');

  const html = renderWaveR9ChartEyePanel(norm);
  assert.ok(html.includes('READ-ONLY ADVISORY'));
  assert.ok(html.includes('STOP_HUNT_LIQUIDITY_SWEEP'));
  assert.ok(html.includes('A3_LIQUIDITY_TRAP_SWEEP'));
  assert.ok(!html.includes('<script>'));
});

test('PR #60: wave-r9-chart-eye-panel.mjs obeys strict CSP (zero innerHTML, zero inline style=)', () => {
  const src = fs.readFileSync(path.join(repoRoot, 'ui/src/wave-r9-chart-eye-panel.mjs'), 'utf8');
  assert.ok(!src.includes('.innerHTML'));
  assert.ok(!src.includes('insertAdjacentHTML'));
  assert.ok(!/\bstyle\s*=\s*["']/.test(src));
});
