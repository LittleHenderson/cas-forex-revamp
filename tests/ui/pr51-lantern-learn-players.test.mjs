import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  LEARN_CHAPTERS,
  LEARN_PLAYERS,
  LEARN_TOUR,
  createDefaultLearnState,
  getLearnStepSpeechText,
  patchLearnPlayerInPlace,
  renderLearnGuidePage,
} from '../../ui/src/learn-guide.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appSource = fs.readFileSync(path.resolve(__dirname, '../../ui/src/app.mjs'), 'utf8');
const stylesSource = fs.readFileSync(path.resolve(__dirname, '../../ui/styles.css'), 'utf8');

test('PR51-UI-01: 04 Learn renders Lantern-style editorial layout, legend bar, 16 TOC jump buttons, 14 animated players, and honesty section', () => {
  const html = renderLearnGuidePage({ learnGuide: createDefaultLearnState() });
  assert.ok(html.includes('Glowing gold words'));
  assert.ok(html.includes("Plain text = what you'll see"));
  assert.ok(html.includes('Blue boxes'));
  assert.ok(html.includes('Animated demo · not a screen recording'));
  assert.ok(html.includes('Keyboard and brake shortcuts'));
  assert.ok(html.includes('What on this page is not real'));
  assert.equal((html.match(/data-gplayer="/g) || []).length, 14);
  assert.equal((html.match(/class="gtoc-link"/g) || []).length, 16);
  assert.equal((html.match(/class="ginfo"/g) || []).length, 13);
  assert.equal(/\bstyle\s*=/i.test(html), false);
  assert.ok(stylesSource.includes('.gcx-0 { left: 0.0000%; }'));
  assert.ok(stylesSource.includes('.gcx-20 { left: 100.0000%; }'));
  assert.ok(stylesSource.includes('.gcy-0 { top: 0.0000%; }'));
  assert.ok(stylesSource.includes('.gcy-18 { top: 100.0000%; }'));
  assert.ok(stylesSource.includes('prefers-reduced-motion: reduce'));
  // Ensure TOC jump uses smooth scroll button without breaking hash routing
  assert.ok(appSource.includes('target.dataset.learnJump'));
  assert.ok(appSource.includes('toggleLearnPlayerPlay'));
});

test('PR51-UI-02: patchLearnPlayerInPlace steps scenes, cursor coordinates, highlights, captions, and voice text with zero innerHTML', () => {
  const mkClassList = (init = []) => {
    const s = new Set(init);
    return {
      add: (...cs) => cs.forEach((c) => s.add(c)),
      remove: (...cs) => cs.forEach((c) => s.delete(c)),
      toggle: (c, f) => (f ? s.add(c) : s.delete(c)),
      contains: (c) => s.has(c),
      [Symbol.iterator]: () => s.values(),
    };
  };
  const mkEl = (attrs = {}, cls = []) => ({
    attrs: { ...attrs },
    classList: mkClassList(cls),
    hidden: false,
    disabled: false,
    textContent: '',
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] ?? null; },
    removeAttribute(k) { delete this.attrs[k]; },
  });

  const scenes = ['unlock', 'score', 'dial', 'trade', 'lab'].map((s) => mkEl({ 'data-gscene': s }));
  const targets = ['badge-demo', 'tour-trend'].map((t) => mkEl({ 'data-gtarget': t }));
  const world = mkEl({ 'data-gworld': 'true' }, ['gworld', 'gzoom-tr']);
  const cursor = mkEl({ 'data-gcursor': 'true' }, ['gcursor', 'gcx-14', 'gcy-2']);
  const ring = mkEl({ 'data-gring': 'true' }, ['gring', 'gcx-14', 'gcy-2']);
  const caps = LEARN_TOUR.steps.map((_, i) => mkEl({ 'data-gcap-step': String(i) }));
  const dots = LEARN_TOUR.steps.map((_, i) => mkEl({ 'data-gplayer-dot': 'tour', 'data-gplayer-step': String(i) }));
  const counter = mkEl();
  const backBtn = mkEl();
  const nextBtn = mkEl();
  const playBtn = mkEl();
  const speakBtn = mkEl();

  const playerEl = {
    attrs: { 'data-gplayer': 'tour', 'data-step': '0' },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    querySelector(sel) {
      if (sel === '[data-gworld="true"]') return world;
      if (sel === '[data-gcursor="true"]') return cursor;
      if (sel === '[data-gring="true"]') return ring;
      if (sel === '[data-gplayer-counter="tour"]') return counter;
      if (sel === '[data-gplayer-back="tour"]') return backBtn;
      if (sel === '[data-gplayer-next="tour"]') return nextBtn;
      if (sel === '[data-gplayer-play="tour"]') return playBtn;
      return null;
    },
    querySelectorAll(sel) {
      if (sel === '[data-gscene]') return scenes;
      if (sel === '[data-gtarget]') return targets;
      if (sel === '[data-gcap-step]') return caps;
      if (sel === '[data-gplayer-dot="tour"]') return dots;
      return [];
    },
  };
  const root = {
    querySelector(sel) { return sel === '[data-gplayer="tour"]' ? playerEl : null; },
    querySelectorAll(sel) { return sel === '[data-gplayer-speak]' ? [speakBtn] : []; },
  };

  // Step 3 is the Rainbow Dial scene (index 3)
  const ok = patchLearnPlayerInPlace(root, 'tour', 3, { playing: true, speaking: true });
  assert.equal(ok, true);
  assert.equal(playerEl.attrs['data-step'], '3');
  assert.equal(scenes.find((s) => s.attrs['data-gscene'] === 'dial').hidden, false);
  assert.equal(scenes.find((s) => s.attrs['data-gscene'] === 'unlock').hidden, true);
  assert.equal(targets.find((t) => t.attrs['data-gtarget'] === 'tour-trend').classList.contains('is-hl'), true);
  assert.equal(world.classList.contains('gzoom-mc'), true);
  assert.equal(cursor.classList.contains('gcx-11'), true);
  assert.equal(cursor.classList.contains('gcy-8'), true);
  assert.equal(ring.classList.contains('is-click'), true);
  assert.equal(caps[3].hidden, false);
  assert.equal(caps[0].hidden, true);
  assert.equal(dots[3].classList.contains('is-active'), true);
  assert.equal(counter.textContent, 'Step 4 / 9');
  assert.equal(backBtn.disabled, false);
  assert.equal(nextBtn.disabled, false);
  assert.equal(playBtn.textContent, 'Pause');
  assert.equal(speakBtn.textContent, 'Speak: ON');

  const spoken = getLearnStepSpeechText('ch5', 2);
  assert.ok(spoken.includes('Strong Trend'));
  assert.ok(spoken.includes('AI LIVE 0.95%'));
  assert.equal(LEARN_CHAPTERS.every((c) => c.steps.length >= 5 && c.guideSteps.length >= 3 && c.goodToKnow.length > 20), true);
  assert.equal(LEARN_PLAYERS.every((p) => p.steps.every((s) => s.cx >= 0 && s.cx <= 20 && s.cy >= 0 && s.cy <= 18)), true);
});
