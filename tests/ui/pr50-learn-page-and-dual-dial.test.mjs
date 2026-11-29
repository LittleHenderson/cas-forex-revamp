import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  LEARN_EPISODES,
  LEARN_GUIDE_SCHEMA,
  createDefaultLearnState,
  renderLearnGuidePage,
} from '../../ui/src/learn-guide.mjs';
import {
  STATIC_AGGRESSION_DIAL,
  applyMarketConditionPreview,
  patchAggressionDialInPlace,
  renderMasterAggressionDial,
} from '../../ui/src/aggression-dial.mjs';
import { renderApp } from '../../ui/src/render.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const learnSource = fs.readFileSync(path.resolve(__dirname, '../../ui/src/learn-guide.mjs'), 'utf8');
const dialSource = fs.readFileSync(path.resolve(__dirname, '../../ui/src/aggression-dial.mjs'), 'utf8');
const stylesSource = fs.readFileSync(path.resolve(__dirname, '../../ui/styles.css'), 'utf8');

test('PR50-UI-01: learn-guide.mjs & aggression-dial.mjs obey strict CSP (zero innerHTML, outerHTML, insertAdjacentHTML, style=)', () => {
  for (const src of [learnSource, dialSource]) {
    assert.equal(src.includes('.innerHTML'), false);
    assert.equal(src.includes('.outerHTML'), false);
    assert.equal(src.includes('insertAdjacentHTML'), false);
    assert.equal(/\bstyle\s*=/i.test(src), false);
  }
  assert.ok(stylesSource.includes('.dial-pos-20 { left: 0.0000%; }'));
  assert.ok(stylesSource.includes('.dial-pos-60 { left: 50.0000%; }'));
  assert.ok(stylesSource.includes('.dial-pos-95 { left: 93.7500%; }'));
  assert.ok(stylesSource.includes('.dial-pos-100 { left: 100.0000%; }'));
});

test('PR50-UI-02: 04 Learn page renders all 10 episodes, Cruise-Control demo, checklists, emergency table, and glossary even when locked', () => {
  assert.equal(LEARN_EPISODES.length, 10);
  const state = {
    route: 'learn',
    source: 'shared fixture',
    projection: null,
    liveStreamConnected: false,
    learnGuide: {
      ...createDefaultLearnState(),
      activeEpisodeId: 'ep4',
      demoMarketMode: 'CHOP',
      demoAiDiscretion: true,
      glossaryCategory: 'safety',
      checkedItems: { d1: true },
    },
  };
  const fullHtml = renderApp(state);
  assert.ok(fullHtml.includes('href="#learn"'));
  assert.ok(fullHtml.includes('data-learn-guide="true"'));
  assert.ok(fullHtml.includes(LEARN_GUIDE_SCHEMA));
  assert.ok(fullHtml.includes('EPISODE 04 OF 10'));
  assert.ok(fullHtml.includes('AI LIVE 0.35%'));
  assert.ok(fullHtml.includes('Print / Save Handbook PDF'));
  assert.ok(fullHtml.includes('161-Parameter Safety Valve'));
  assert.equal(/\bstyle\s*=/i.test(fullHtml), false);

  const lockedDemoHtml = renderLearnGuidePage({
    learnGuide: { ...createDefaultLearnState(), demoAiDiscretion: false },
  });
  assert.ok(lockedDemoHtml.includes('LOCKED 0.60%'));
});

test('PR50-UI-03: Master Dial renders Dual-Marker live pointer & AI LIVE preset tag and patches cleanly in-place', () => {
  const boosted = {
    ...STATIC_AGGRESSION_DIAL,
    masterRiskBps: 60,
    effectiveRiskBps: 95,
    aiDiscretionEnabled: true,
    aiDiscretionCeilingBps: 100,
    marketCondition: 'STRONG_TREND',
  };
  const html = renderMasterAggressionDial(boosted);
  assert.ok(html.includes('data-dial-base-pin="true">BASE 0.60%'));
  assert.ok(html.includes('dial-pos-60'));
  assert.ok(html.includes('data-dial-live-marker="true"'));
  assert.ok(html.includes('dial-pos-95'));
  assert.ok(html.includes('AI LIVE 0.95%'));
  assert.ok(html.includes('data-dial-preset-ai-tag="95">AI LIVE</span>'));
  assert.equal(/\bstyle\s*=/i.test(html), false);

  const previewStrong = applyMarketConditionPreview(
    { ...STATIC_AGGRESSION_DIAL, masterRiskBps: 60, aiDiscretionEnabled: true, aiDiscretionCeilingBps: 100 },
    'STRONG_TREND',
  );
  const htmlStrong = renderMasterAggressionDial(previewStrong);
  assert.ok(htmlStrong.includes('dial-pos-100'));
  assert.ok(htmlStrong.includes('AI LIVE 1.00%'));

  // Verify zero-innerHTML in-place patching when switching to AI Discretion OFF (locks to 0.60%)
  const classesOf = (init = []) => {
    const s = new Set(init);
    return {
      add: (c) => s.add(c),
      remove: (c) => s.delete(c),
      toggle: (c, force) => (force ? s.add(c) : s.delete(c)),
      contains: (c) => s.has(c),
    };
  };
  const makeEl = (attrs = {}, cls = []) => ({
    attrs: { ...attrs },
    classList: classesOf(cls),
    textContent: '',
    hidden: false,
    disabled: false,
    value: '',
    children: {},
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    querySelector(sel) { return this.children[sel] ?? null; },
    querySelectorAll(sel) { return this.children[sel] ?? []; },
  });
  const livePillTxt = makeEl();
  const liveMarker = makeEl({}, ['dial-pos-95', 'dial-lvl-10', 'is-shifted']);
  liveMarker.children['[data-dial-live-pill-text="true"]'] = livePillTxt;
  const basePin = makeEl({}, ['dial-pos-60']);
  const legend = makeEl({}, ['dial-lvl-10']);
  const preset95Tag = makeEl();
  const preset95Btn = makeEl({ 'data-dial-master-preset': '95' }, ['is-ai-live']);
  preset95Btn.children['[data-dial-preset-ai-tag]'] = preset95Tag;

  const masterEl = makeEl({ 'data-aggression-dial': 'master' }, ['dial-lvl-10']);
  masterEl.children['[data-dial-base-pin="true"]'] = basePin;
  masterEl.children['[data-dial-live-marker="true"]'] = liveMarker;
  masterEl.children['[data-dial-live-legend="true"]'] = legend;
  masterEl.children['[data-dial-master-preset]'] = [preset95Btn];

  const root = { querySelector: (sel) => (sel === '[data-aggression-dial="master"]' ? masterEl : null) };
  patchAggressionDialInPlace(root, {
    ...boosted,
    aiDiscretionEnabled: false,
    effectiveRiskBps: 60,
  });
  assert.equal(liveMarker.classList.contains('dial-pos-60'), true);
  assert.equal(liveMarker.classList.contains('dial-pos-95'), false);
  assert.equal(liveMarker.classList.contains('is-locked'), true);
  assert.equal(livePillTxt.textContent, 'LOCKED 0.60%');
  assert.equal(preset95Btn.classList.contains('is-ai-live'), false);
  assert.equal(preset95Tag.hidden, true);
  assert.ok(legend.textContent.includes('AI Discretion OFF'));
});
