/**
 * CAS FOREX 04 Learn — Lantern-Grade Interactive Visual Guide (Update 51).
 * Pure DOM/CSS animated 640x360 mini-app walkthroughs with gliding cursor,
 * glowing gold action highlights, calm blue Good-to-know cards, keyboard
 * stepping, and optional synchronized voice narration.
 * Zero inline attributes, zero dynamic HTML injection, read-only teaching demos.
 */
function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export const LEARN_GUIDE_SCHEMA = 'cas.forex.learn.guide.v2';

const CURSOR_SVG = `<svg class="gcursor-svg" width="22" height="22" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 3.2L19.4 13.4L12.7 14.3L15.8 20.5L13.1 21.8L10 15.6L5.2 19.6Z" fill="#FFFFFF" stroke="#111114" stroke-width="1.8" stroke-linejoin="round"/></svg>`;

function renderParts(parts) {
  return parts.map((p) => (
    typeof p === 'string'
      ? escapeHtml(p)
      : `<span class="gdo">${escapeHtml(p.do)}</span>`
  )).join('');
}

function partsToSpeech(parts) {
  return parts.map((p) => (typeof p === 'string' ? p : p.do)).join('');
}

function miniChrome(activeTab, badgeText, lockText, extraCls = '') {
  const tabs = [
    ['operate', '01 Operate'],
    ['review', '02 Review'],
    ['setup', '03 Setup'],
    ['learn', '04 Learn'],
  ];
  return `
    <div class="gm-topbar ${extraCls}">
      <div class="gm-brand"><span class="gm-logo" aria-hidden="true">CF</span><span>CAS Forex</span></div>
      <div class="gm-nav">${tabs.map(([id, lbl]) => `<span class="gm-tab${activeTab === id ? ' is-on' : ''}" data-gtarget="tab-${id}">${lbl}</span>`).join('')}</div>
      <div class="gm-badges">
        <span class="gm-pill gm-pill-demo" data-gtarget="badge-demo">${escapeHtml(badgeText)}</span>
        <span class="gm-pill gm-pill-lock" data-gtarget="badge-lock">${escapeHtml(lockText)}</span>
      </div>
    </div>`;
}

function qrMatrixHtml() {
  const pattern = [
    1,1,1,0,1,1,1,
    1,0,1,1,1,0,1,
    1,1,1,0,1,1,1,
    0,1,0,1,0,1,0,
    1,1,0,1,1,0,1,
    1,0,1,0,1,1,0,
    1,1,1,0,0,1,1,
  ];
  return `<div class="gm-qr-grid" aria-hidden="true">${pattern.map((v) => `<span class="gm-qr-px${v ? ' is-on' : ''}"></span>`).join('')}</div>`;
}

function stageTour() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Locked', 'gm-tour-bar')}
    <div class="gm-scene" data-gscene="unlock">
      <div class="gm-card gm-unlock-box">
        <div class="gm-eyebrow">OWNER ACCESS</div>
        <div class="gm-row-split">
          <div class="gm-input" data-gtarget="tour-key">••••••••••••••••••••</div>
          <span class="gm-btn gm-btn-amber" data-gtarget="tour-unlock">Unlock Live Cockpit</span>
        </div>
        <div class="gm-subnote">Padlock turns emerald green once your Owner Key is verified.</div>
      </div>
    </div>
    <div class="gm-scene" data-gscene="score" hidden>
      <div class="gm-grid-4" data-gtarget="tour-score">
        <div class="gm-kpi"><span class="gm-kpi-lbl">STARTING BALANCE</span><strong class="gm-kpi-val">$200,000.00</strong><span class="gm-chip gm-chip-amber">RECOVERY WATCH</span></div>
        <div class="gm-kpi"><span class="gm-kpi-lbl">SESSION P/L</span><strong class="gm-kpi-val gm-pos">+$1,420.00</strong><span class="gm-chip">+0.71% today</span></div>
        <div class="gm-kpi"><span class="gm-kpi-lbl">50% BANK VAULT</span><strong class="gm-kpi-val gm-teal">+$710.00</strong><span class="gm-chip">Protected profit</span></div>
        <div class="gm-kpi"><span class="gm-kpi-lbl">8-HOUR CLOCK</span><strong class="gm-kpi-val">03:42:15</strong><span class="gm-chip">Session remaining</span></div>
      </div>
    </div>
    <div class="gm-scene" data-gscene="dial" hidden>
      <div class="gm-card">
        <div class="gm-row-split">
          <div><span class="gm-eyebrow">MASTER RAINBOW DIAL</span><div class="gm-big-pct">BASE 0.60% -> AI LIVE 0.95%</div></div>
          <span class="gm-pill gm-pill-ok">AI Discretion: ON</span>
        </div>
        <div class="gm-pills-row">
          <span class="gm-chip">Chop</span>
          <span class="gm-chip">Trend</span>
          <span class="gm-chip gm-chip-hot" data-gtarget="tour-trend">Strong Trend</span>
          <span class="gm-chip">After Loss</span>
        </div>
        <div class="gm-rainbow-wrap" data-gtarget="tour-dial">
          <div class="gm-rainbow-bar"></div>
          <span class="gm-dial-base"><span class="gm-dial-tag">BASE 0.60%</span></span>
          <span class="gm-dial-live gm-dial-live-95"><span class="gm-dial-live-tag">AI LIVE 0.95%</span></span>
        </div>
      </div>
    </div>
    <div class="gm-scene" data-gscene="trade" hidden>
      <div class="gm-grid-2">
        <div class="gm-card" data-gtarget="tour-valve">
          <div class="gm-eyebrow">161-PARAM SAFETY VALVE</div>
          <div class="gm-valve-row"><strong class="gm-pos">0.78</strong><span>Min 0.55</span><span class="gm-chip gm-chip-ok">PASS</span></div>
          <div class="gm-brakes-mini">
            <span class="gm-btn gm-btn-amber" data-gtarget="tour-pause">Pause AI new risk</span>
            <span class="gm-btn gm-btn-red">Emergency close all</span>
          </div>
        </div>
        <div class="gm-card" data-gtarget="tour-chart">
          <div class="gm-eyebrow">XAUUSD · M5 CANDLES</div>
          <div class="gm-candles">
            <span class="gm-line gm-line-tp">TAKE_PROFIT</span>
            <span class="gm-line gm-line-entry">ENTRY</span>
            <span class="gm-line gm-line-stop">STOP</span>
            <span class="gm-c gm-c-up gm-ch-2"></span>
            <span class="gm-c gm-c-dn gm-ch-1"></span>
            <span class="gm-c gm-c-up gm-ch-3"></span>
            <span class="gm-c gm-c-up gm-ch-4"></span>
            <span class="gm-c gm-c-dn gm-ch-2"></span>
            <span class="gm-c gm-c-up gm-ch-5"></span>
          </div>
        </div>
      </div>
    </div>
    <div class="gm-scene" data-gscene="lab" hidden>
      <div class="gm-grid-2">
        <div class="gm-card">
          <div class="gm-eyebrow">AI STRATEGY LAB · FIELD NOTE</div>
          <div class="gm-note-box">Skip gold spikes during the first 10 minutes after CPI news.</div>
          <span class="gm-btn gm-btn-gold" data-gtarget="tour-pin">Pin Note to AI Memory</span>
        </div>
        <div class="gm-card">
          <div class="gm-eyebrow">02 REVIEW & VOICE HELPER</div>
          <div class="gm-receipt-row"><span>1. Signal</span><span>2. Gate</span><span>3. Size</span><span>4. Receipt</span></div>
          <div class="gm-fab-row"><span class="gm-btn gm-btn-teal" data-gtarget="tour-explainer">Explainer · Ask anything</span></div>
        </div>
      </div>
    </div>`;
}

function stageCh1() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Read-Only', 'gm-ch1-bar')}
    <div class="gm-card gm-unlock-card">
      <div class="gm-row-split">
        <div>
          <div class="gm-eyebrow">OWNER UNLOCK</div>
          <div class="gm-title-sm">Controls stay locked until you enter your Owner Key</div>
        </div>
        <span class="gm-lock-status" data-gtarget="ch1-status">
          <span class="gm-only-locked">Locked · Safe View</span>
          <span class="gm-only-unlocked">Owner Full Control</span>
        </span>
      </div>
      <div class="gm-row-split gm-mt">
        <div class="gm-input" data-gtarget="ch1-input">cas_owner_••••••••••••••••</div>
        <span class="gm-btn gm-btn-amber" data-gtarget="ch1-unlock">Unlock Live Cockpit</span>
        <span class="gm-btn gm-btn-ghost" data-gtarget="ch1-lock">Lock</span>
      </div>
      <div class="gm-subnote gm-only-unlocked">Verified · You can now adjust dials, pause the AI, or pin notes.</div>
    </div>`;
}

function stageCh2() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card">
        <div class="gm-row-split">
          <span class="gm-btn gm-btn-amber" data-gtarget="ch2-open">Pair Phone / Tablet (QR)</span>
          <span class="gm-chip">120s code</span>
        </div>
        <div class="gm-qr-box" data-gtarget="ch2-qr">
          ${qrMatrixHtml()}
          <div class="gm-qr-meta">
            <strong>One-time pairing code</strong>
            <span>Expires automatically in 01:48</span>
            <span class="gm-btn gm-btn-red gm-btn-sm" data-gtarget="ch2-revoke">Revoke Pairing Code</span>
          </div>
        </div>
      </div>
      <div class="gm-card gm-phone-frame" data-gtarget="ch2-phone">
        <div class="gm-phone-notch"></div>
        <div class="gm-eyebrow">READ-ONLY PHONE VIEW</div>
        <div class="gm-kpi-val gm-pos">+$1,420.00</div>
        <div class="gm-chip gm-chip-amber gm-mt-xs" data-gtarget="ch2-locked">CONTROLS LOCKED · LOOK ONLY</div>
        <div class="gm-subnote">Watch balances and open trades safely from the couch.</div>
      </div>
    </div>`;
}

function stageCh3() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-4 gm-mt-sm">
      <div class="gm-kpi" data-gtarget="ch3-start">
        <span class="gm-kpi-lbl">1. STARTING BALANCE</span>
        <strong class="gm-kpi-val">$200,000.00</strong>
        <span class="gm-chip gm-chip-amber" data-gtarget="ch3-rec">RECOVERY MODE</span>
        <span class="gm-mini-foot" data-gtarget="ch3-offline">Hugo's Way offline · excluded</span>
      </div>
      <div class="gm-kpi" data-gtarget="ch3-pl">
        <span class="gm-kpi-lbl">2. SESSION P/L</span>
        <strong class="gm-kpi-val gm-pos">+$1,420.00</strong>
        <span class="gm-chip">+0.71% this shift</span>
      </div>
      <div class="gm-kpi" data-gtarget="ch3-vault">
        <span class="gm-kpi-lbl">3. 50% BANK VAULT</span>
        <strong class="gm-kpi-val gm-teal">+$710.00</strong>
        <span class="gm-chip gm-chip-ok">Half of closed wins saved</span>
      </div>
      <div class="gm-kpi" data-gtarget="ch3-clock">
        <span class="gm-kpi-lbl">4. 8-HOUR CLOCK</span>
        <strong class="gm-kpi-val">03:42:15</strong>
        <span class="gm-chip">Fresh shift every 8h</span>
      </div>
    </div>`;
}

function stageCh4() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-card gm-mt-sm">
      <div class="gm-eyebrow">AI BRAIN SWITCHER (TOP BAR)</div>
      <div class="gm-pills-row">
        <span class="gm-chip gm-chip-ok" data-gtarget="ch4-claude">#1 Claude Fable 5.2 (Primary)</span>
        <span class="gm-chip">#2 Gemini Neon</span>
        <span class="gm-chip gm-chip-amber" data-gtarget="ch4-qwen">#9 Qwen 3 0.6B (Local Backup)</span>
      </div>
      <div class="gm-row-split gm-mt">
        <div class="gm-pills-row">
          <span class="gm-eyebrow">SPEED:</span>
          <span class="gm-btn gm-btn-amber gm-btn-sm" data-gtarget="ch4-auto">Auto (2-Speed)</span>
          <span class="gm-btn gm-btn-ghost gm-btn-sm" data-gtarget="ch4-deep">Deep (High)</span>
        </div>
        <span class="gm-pill gm-pill-ok" data-gtarget="ch4-reflex">50ms Reflex Stop-Loss: INDEPENDENT</span>
      </div>
      <div class="gm-subnote">Deep thinking analyzes trades calmly while the 50ms stop-loss lane protects you instantly.</div>
    </div>`;
}

function stageCh5() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-card gm-mt-sm gm-dial-card">
      <div class="gm-row-split">
        <div class="gm-dial-head-read" data-gtarget="ch5-readout">
          <span class="gm-dial-num gm-d-base">0.60%</span>
          <span class="gm-dial-num gm-d-hot">0.95%</span>
          <span class="gm-dial-num gm-d-cool">0.35%</span>
          <span class="gm-dial-num gm-d-lock">0.60%</span>
          <div class="gm-dial-meta">
            <strong class="gm-d-base">Balanced · Home Setting</strong>
            <strong class="gm-d-hot">High Risk · Base 0.60% -> AI 0.95%</strong>
            <strong class="gm-d-cool">Safe · Base 0.60% -> AI 0.35%</strong>
            <strong class="gm-d-lock">Balanced · AI Discretion Locked OFF</strong>
          </div>
        </div>
        <span class="gm-pill gm-pill-toggle" data-gtarget="ch5-toggle">
          <span class="gm-d-on">AI Discretion: ON</span>
          <span class="gm-d-off">AI Discretion: OFF</span>
        </span>
      </div>
      <div class="gm-pills-row gm-mt-xs">
        <span class="gm-chip" data-gtarget="ch5-chop">Chop</span>
        <span class="gm-chip">Trend</span>
        <span class="gm-chip" data-gtarget="ch5-strong">Strong Trend</span>
        <span class="gm-chip">After Loss</span>
      </div>
      <div class="gm-rainbow-wrap gm-mt-xs" data-gtarget="ch5-bar">
        <div class="gm-rainbow-bar"></div>
        <span class="gm-dial-base" data-gtarget="ch5-base"><span class="gm-dial-tag">BASE 0.60%</span></span>
        <span class="gm-dial-live" data-gtarget="ch5-live">
          <span class="gm-dial-live-tag gm-d-base">AI LIVE 0.60%</span>
          <span class="gm-dial-live-tag gm-d-hot">AI LIVE 0.95%</span>
          <span class="gm-dial-live-tag gm-d-cool">AI LIVE 0.35%</span>
          <span class="gm-dial-live-tag gm-d-lock">LOCKED 0.60%</span>
        </span>
      </div>
      <div class="gm-presets-6">
        <span class="gm-preset">Safe 0.20%</span>
        <span class="gm-preset">Steady 0.40%</span>
        <span class="gm-preset gm-preset-base" data-gtarget="ch5-p-bal">Balanced 0.60%</span>
        <span class="gm-preset">Risky 0.85%</span>
        <span class="gm-preset gm-preset-hi" data-gtarget="ch5-p-hi">High Risk 0.95% <em class="gm-ai-tag">AI LIVE</em></span>
        <span class="gm-preset">Extreme 1.00%</span>
      </div>
    </div>`;
}

function stageCh6() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card gm-hg-card" data-gtarget="ch6-hg">
        <div class="gm-eyebrow">DEMO HIGH-GROWTH GYM</div>
        <div class="gm-big-pct">5.00% Practice Cap</div>
        <div class="gm-chip gm-chip-purple" data-gtarget="ch6-zero">$0.00 real cash at risk</div>
        <span class="gm-btn gm-btn-amber gm-mt-xs" data-gtarget="ch6-off">Disable High-Growth Mode</span>
      </div>
      <div class="gm-card" data-gtarget="ch6-real">
        <div class="gm-eyebrow">REAL-MONEY HARD WALLS</div>
        <div class="gm-kv-list">
          <div data-gtarget="ch6-wall1"><span>Max Risk / Trade</span><strong>1.00% HARD CAP</strong></div>
          <div data-gtarget="ch6-wall2"><span>Max Drawdown</span><strong>10.00% HARD STOP</strong></div>
          <div><span>High-Growth Toggle</span><strong>LOCKED OUT</strong></div>
        </div>
      </div>
    </div>`;
}

function stageCh7() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-card gm-mt-sm">
      <div class="gm-eyebrow">COMPOUNDING & PROFIT PROTECTION</div>
      <div class="gm-pills-row">
        <span class="gm-btn gm-btn-ghost gm-btn-sm" data-gtarget="ch7-full">100% Full Compound</span>
        <span class="gm-btn gm-btn-amber gm-btn-sm" data-gtarget="ch7-split">50% / 50% Balanced Split</span>
        <span class="gm-btn gm-btn-ghost gm-btn-sm">Safe Sweep</span>
      </div>
      <div class="gm-grid-2 gm-mt-xs">
        <div class="gm-subcard" data-gtarget="ch7-house">
          <div class="gm-eyebrow">2X HOUSE MONEY MILESTONE</div>
          <div class="gm-bar-track"><span class="gm-bar-fill gm-bar-65"></span></div>
          <div class="gm-subnote">$200k -> $400k: pull original seed out, trade only profits.</div>
        </div>
        <div class="gm-subcard" data-gtarget="ch7-news">
          <div class="gm-eyebrow">NEWS SHOCK SHIELD</div>
          <div class="gm-chip gm-chip-amber">US CPI in 14m · Entries Paused</div>
          <div class="gm-subnote">Automatically steps aside before major news spikes.</div>
        </div>
      </div>
    </div>`;
}

function stageCh8() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-4 gm-mt-sm">
      <div class="gm-kpi" data-gtarget="ch8-bal"><span class="gm-kpi-lbl">BALANCE</span><strong class="gm-kpi-val">$200,000</strong></div>
      <div class="gm-kpi" data-gtarget="ch8-open"><span class="gm-kpi-lbl">OPEN P/L</span><strong class="gm-kpi-val gm-pos">+$310</strong></div>
      <div class="gm-kpi" data-gtarget="ch8-eq"><span class="gm-kpi-lbl">EQUITY</span><strong class="gm-kpi-val gm-teal">$200,310</strong></div>
      <div class="gm-kpi" data-gtarget="ch8-real"><span class="gm-kpi-lbl">REALIZED</span><strong class="gm-kpi-val gm-pos">+$1,420</strong></div>
    </div>
    <div class="gm-card gm-mt-xs">
      <div class="gm-eyebrow">80 / 12 / 8 REAL-MONEY VAULT SPLIT</div>
      <div class="gm-split-bar" data-gtarget="ch8-split">
        <span class="gm-seg-80">80% Safe Harbor</span>
        <span class="gm-seg-12">12% Primary</span>
        <span class="gm-seg-8">8%</span>
      </div>
      <div class="gm-row-split gm-mt-xs">
        <span class="gm-chip gm-chip-ok" data-gtarget="ch8-gates">5 / 5 Readiness Gates Passed</span>
        <span class="gm-btn gm-btn-ghost gm-btn-sm" data-gtarget="ch8-arm">Two-Key Live Arming (Locked)</span>
      </div>
    </div>`;
}

function stageCh9() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card">
        <div class="gm-eyebrow">4 EMERGENCY BRAKE PEDALS</div>
        <div class="gm-brakes-grid">
          <span class="gm-btn gm-btn-amber" data-gtarget="ch9-pause">Pause AI new risk</span>
          <span class="gm-btn gm-btn-ok" data-gtarget="ch9-resume">Resume AI loop</span>
          <span class="gm-btn gm-btn-ghost" data-gtarget="ch9-stop">Stop AI trader</span>
          <span class="gm-btn gm-btn-red" data-gtarget="ch9-close">Emergency close all</span>
        </div>
      </div>
      <div class="gm-card" data-gtarget="ch9-hud">
        <div class="gm-eyebrow">161-PARAM SAFETY VALVE HUD</div>
        <div class="gm-valve-row">
          <strong class="gm-pos">Score 0.78</strong>
          <span>Gate 0.55</span>
          <span class="gm-chip gm-chip-ok" data-gtarget="ch9-pass">PASS · ALLOWED</span>
        </div>
        <div class="gm-bar-track gm-mt-xs"><span class="gm-bar-fill gm-bar-78"></span></div>
        <div class="gm-subnote">Any score below 0.55 is blocked automatically before an order is sent.</div>
      </div>
    </div>`;
}

function stageCh10() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card">
        <div class="gm-row-split">
          <span class="gm-eyebrow">XAUUSD · M5 LIVE CHART</span>
          <div class="gm-pills-row">
            <span class="gm-chip gm-chip-ok" data-gtarget="ch10-single">Single</span>
            <span class="gm-chip" data-gtarget="ch10-quad">Quad</span>
          </div>
        </div>
        <div class="gm-candles gm-mt-xs" data-gtarget="ch10-candles">
          <span class="gm-line gm-line-tp" data-gtarget="ch10-tp">TAKE_PROFIT 2,684</span>
          <span class="gm-line gm-line-entry" data-gtarget="ch10-entry">ENTRY 2,662</span>
          <span class="gm-line gm-line-stop" data-gtarget="ch10-stop">STOP 2,650</span>
          <span class="gm-c gm-c-up gm-ch-2"></span>
          <span class="gm-c gm-c-dn gm-ch-1"></span>
          <span class="gm-c gm-c-up gm-ch-3"></span>
          <span class="gm-c gm-c-dn gm-ch-2"></span>
          <span class="gm-c gm-c-up gm-ch-4"></span>
          <span class="gm-c gm-c-up gm-ch-5"></span>
        </div>
      </div>
      <div class="gm-card" data-gtarget="ch10-radar">
        <div class="gm-eyebrow">20-MARKET RADAR</div>
        <div class="gm-pills-row">
          <span class="gm-chip gm-chip-ok">All 20</span>
          <span class="gm-chip" data-gtarget="ch10-idx">Indices</span>
          <span class="gm-chip">Forex</span>
          <span class="gm-chip" data-gtarget="ch10-held">Held (1)</span>
        </div>
        <div class="gm-radar-rows">
          <div class="gm-radar-row" data-gtarget="ch10-row"><span>XAUUSD</span><span class="gm-pos">BUY 0.78</span><span>Held</span></div>
          <div class="gm-radar-row"><span>EURUSD</span><span>WATCH 0.61</span><span>Open</span></div>
          <div class="gm-radar-row"><span>NAS100</span><span>WAIT 0.44</span><span>Quiet</span></div>
        </div>
      </div>
    </div>`;
}

function stageCh11() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-card gm-mt-sm">
      <div class="gm-row-split">
        <span class="gm-eyebrow">5 PARALLEL PRACTICE TIERS</span>
        <span class="gm-chip gm-chip-amber" data-gtarget="ch11-repl">Auto-Replenish <= 70%</span>
      </div>
      <div class="gm-tiers-5" data-gtarget="ch11-tiers">
        <div class="gm-tier"><span>$300</span><strong class="gm-pos">+2.1%</strong></div>
        <div class="gm-tier"><span>$1,000</span><strong class="gm-pos">+1.9%</strong></div>
        <div class="gm-tier" data-gtarget="ch11-t5k"><span>$5,000</span><strong class="gm-pos">+2.4%</strong></div>
        <div class="gm-tier"><span>$50,000</span><strong class="gm-pos">+2.3%</strong></div>
        <div class="gm-tier"><span>$300,000</span><strong class="gm-pos">+2.2%</strong></div>
      </div>
      <div class="gm-subcard gm-mt-xs" data-gtarget="ch11-optb">
        <div class="gm-row-split">
          <strong>Option B · $5,000.00 Micro Futures Proof</strong>
          <span class="gm-chip gm-chip-ok" data-gtarget="ch11-micros">MNQ · MYM · MES · MGC</span>
        </div>
        <div class="gm-subnote">Tests real broker fees and small contract sizing before you ever scale up.</div>
      </div>
    </div>`;
}

function stageCh12() {
  return `
    ${miniChrome('operate', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card">
        <div class="gm-eyebrow">SELF-LEARNING STRATEGY LAB</div>
        <div class="gm-strat-list">
          <div class="gm-strat-row" data-gtarget="ch12-active"><span>S1 Trend Pullback</span><span class="gm-chip gm-chip-ok">ACTIVE</span></div>
          <div class="gm-strat-row" data-gtarget="ch12-quar"><span>S3 Chop Scalp</span><span class="gm-chip gm-chip-red">QUARANTINED · 4L</span></div>
          <div class="gm-strat-row" data-gtarget="ch12-shadow"><span>S5 London Open</span><span class="gm-chip gm-chip-amber">SHADOW 30/30</span></div>
        </div>
        <div class="gm-pills-row gm-mt-xs" data-gtarget="ch12-flow">
          <span class="gm-btn gm-btn-ghost gm-btn-sm">+1 Win</span>
          <span class="gm-btn gm-btn-ghost gm-btn-sm">+5 Wins</span>
        </div>
      </div>
      <div class="gm-card">
        <div class="gm-row-split">
          <span class="gm-eyebrow">TWO-WAY FIELD NOTEBOOK</span>
          <span class="gm-chip gm-chip-ok gm-lab-pinned" data-gtarget="ch12-badge">PINNED FOR AI</span>
        </div>
        <div class="gm-input gm-mt-xs" data-gtarget="ch12-head">Avoid Friday late chop</div>
        <div class="gm-note-box gm-mt-xs" data-gtarget="ch12-body">Pause new gold scalps after 2 PM Friday when spreads widen.</div>
        <span class="gm-btn gm-btn-gold gm-mt-xs" data-gtarget="ch12-pin">Pin Note to AI Memory</span>
      </div>
    </div>`;
}

function stageCh13() {
  return `
    ${miniChrome('review', 'DEMO MODE', 'Owner OK')}
    <div class="gm-grid-2 gm-mt-sm">
      <div class="gm-card" data-gtarget="ch13-chain">
        <div class="gm-eyebrow">02 REVIEW · 4-STAGE RECEIPT</div>
        <div class="gm-chain-list">
          <div data-gtarget="ch13-s1"><strong>1. Signal</strong><span>XAUUSD BUY · Score 0.78</span></div>
          <div data-gtarget="ch13-s2"><strong>2. 161-Pt Gate</strong><span>All checks passed</span></div>
          <div><strong>3. Risk & Size</strong><span>0.60% · 0.06 lots</span></div>
          <div data-gtarget="ch13-s4"><strong>4. Broker Fill</strong><span>Ticket #14028089 verified</span></div>
        </div>
      </div>
      <div class="gm-card gm-explainer-card">
        <div class="gm-eyebrow">VOICE & TEXT EXPLAINER</div>
        <div class="gm-pills-row gm-mt-xs">
          <span class="gm-btn gm-btn-teal gm-btn-sm" data-gtarget="ch13-open">Explainer</span>
          <span class="gm-btn gm-btn-amber gm-btn-sm" data-gtarget="ch13-ask">What am I looking at?</span>
          <span class="gm-btn gm-btn-ghost gm-btn-sm" data-gtarget="ch13-mic">Talk (Mic)</span>
        </div>
        <div class="gm-subnote gm-mt-xs">Reads the current screen in plain English — zero trading jargon.</div>
      </div>
    </div>`;
}

export const LEARN_TOUR = {
  id: 'tour',
  anchor: 'learn-tour',
  title: 'The 60-second tour',
  subtitle: 'From locked screen to live risk check and AI coaching note, the way most people use CAS Forex the first time.',
  stageHtml: stageTour(),
  steps: [
    {
      scene: 'unlock', cx: 14, cy: 2, zoom: 'gzoom-tr', target: 'badge-demo', click: false,
      caption: ['Start by checking the ', { do: 'DEMO MODE' }, ' badge in the top corner so you know you are using play money.'],
    },
    {
      scene: 'unlock', cx: 15, cy: 5, zoom: 'gzoom-tc', target: 'tour-unlock', click: true,
      caption: ['Paste your Owner Key and click ', { do: 'Unlock Live Cockpit' }, ' to turn on full controls.'],
    },
    {
      scene: 'score', cx: 10, cy: 9, zoom: 'gzoom-wide', target: 'tour-score', click: false,
      caption: ['Read your ', { do: '4-card scoreboard' }, ': Starting Balance, Session P/L, your 50% Bank Vault, and the 8-hour clock.'],
    },
    {
      scene: 'dial', cx: 11, cy: 8, zoom: 'gzoom-mc', target: 'tour-trend', click: true,
      caption: ['Click ', { do: 'Strong Trend' }, ' on the Rainbow Dial and watch the glowing AI LIVE 0.95% diamond glide past your 0.60% home base.'],
    },
    {
      scene: 'trade', cx: 5, cy: 8, zoom: 'gzoom-ml', target: 'tour-valve', click: false,
      caption: ['Before every order, check the ', { do: '161-Param Safety Valve' }, ': scores at or above 0.55 pass; weaker setups are blocked.'],
    },
    {
      scene: 'trade', cx: 15, cy: 10, zoom: 'gzoom-mr', target: 'tour-chart', click: false,
      caption: ['Watch the live ', { do: 'M5 candlestick chart' }, ' with ENTRY, STOP, and TAKE_PROFIT lines drawn directly on price.'],
    },
    {
      scene: 'trade', cx: 4, cy: 13, zoom: 'gzoom-bl', target: 'tour-pause', click: true,
      caption: ['Need a break? Click ', { do: 'Pause AI new risk' }, ' to stop fresh entries while open stop-losses stay armed.'],
    },
    {
      scene: 'lab', cx: 5, cy: 13, zoom: 'gzoom-bl', target: 'tour-pin', click: true,
      caption: ['Inside the AI Strategy Lab, write a rule and click ', { do: 'Pin Note to AI Memory' }, ' so the AI keeps your coaching note.'],
    },
    {
      scene: 'lab', cx: 15, cy: 13, zoom: 'gzoom-br', target: 'tour-explainer', click: true,
      caption: ['Open 02 Review for trade receipts, or click ', { do: 'Explainer' }, ' anytime to ask what a panel means in plain English.'],
    },
  ],
};

export const LEARN_CHAPTERS = [
  {
    id: 'ch1',
    num: 1,
    anchor: 'learn-ch-1',
    tocLabel: '1. Unlock and check DEMO mode',
    title: '1. Unlock and check DEMO mode',
    subtitle: 'Make sure you are in practice mode, then unlock the controls safely with your Owner Key.',
    stageHtml: stageCh1(),
    steps: [
      { cx: 14, cy: 2, zoom: 'gzoom-tr', target: 'badge-demo', click: false, caption: ['Look at the top right for ', { do: 'DEMO MODE' }, ' so you know no real cash is on the line.'] },
      { cx: 17, cy: 2, zoom: 'gzoom-tr', target: 'ch1-status', click: false, caption: ['Notice the padlock says ', { do: 'Locked · Safe View' }, ' — nobody can move a switch yet.'] },
      { cx: 6, cy: 11, zoom: 'gzoom-ml', target: 'ch1-input', click: true, caption: ['Click inside the ', { do: 'Owner Key' }, ' field and paste your private key.'] },
      { cx: 13, cy: 11, zoom: 'gzoom-mc', target: 'ch1-unlock', click: true, caption: ['Click ', { do: 'Unlock Live Cockpit' }, ' and watch the badge turn green Owner Full Control.'] },
      { cx: 18, cy: 11, zoom: 'gzoom-mr', target: 'ch1-lock', click: true, caption: ['When you step away from your desk, click ', { do: 'Lock' }, ' to seal the cockpit again.'] },
    ],
    guideSteps: [
      ['Check that ', { do: 'DEMO MODE' }, ' is visible in the top bar before changing anything.'],
      ['Paste your Owner Key and click ', { do: 'Unlock Live Cockpit' }, '. The lock pill turns green and says Owner Full Control.'],
      ['Click ', { do: 'Lock' }, ' whenever you finish making changes so accidental taps cannot trigger anything.'],
    ],
    goodToKnow: 'When the cockpit is locked, you can still read every chart, balance, and lesson — locked mode is completely safe for browsing.',
  },
  {
    id: 'ch2',
    num: 2,
    anchor: 'learn-ch-2',
    tocLabel: '2. Pair your phone safely',
    title: '2. Pair your phone safely',
    subtitle: 'Watch your trades from your phone or tablet without ever risking an accidental pocket tap.',
    stageHtml: stageCh2(),
    steps: [
      { cx: 5, cy: 6, zoom: 'gzoom-tl', target: 'ch2-open', click: true, caption: ['From your unlocked computer, click ', { do: 'Pair Phone / Tablet (QR)' }, '.'] },
      { cx: 4, cy: 11, zoom: 'gzoom-ml', target: 'ch2-qr', click: false, caption: ['Point your phone camera at the ', { do: '120-second QR code' }, ' to open your live view.'] },
      { cx: 15, cy: 9, zoom: 'gzoom-mr', target: 'ch2-phone', click: false, caption: ['Your phone loads the live ', { do: 'READ-ONLY PHONE VIEW' }, ' showing balances and open positions.'] },
      { cx: 15, cy: 12, zoom: 'gzoom-mr', target: 'ch2-locked', click: false, caption: ['Check the ', { do: 'CONTROLS LOCKED' }, ' banner — your phone can look, never touch or trade.'] },
      { cx: 7, cy: 14, zoom: 'gzoom-bl', target: 'ch2-revoke', click: true, caption: ['Done watching or lost a tablet? Click ', { do: 'Revoke Pairing Code' }, ' to disconnect it instantly.'] },
    ],
    guideSteps: [
      ['Click ', { do: 'Pair Phone / Tablet (QR)' }, ' on your desktop while unlocked.'],
      ['Scan the ', { do: 'QR code' }, ' within 120 seconds using your phone or tablet camera.'],
      ['Click ', { do: 'Revoke Pairing Code' }, ' anytime to expire the link immediately.'],
    ],
    goodToKnow: 'Phone pairing follows the "look, don\'t touch" rule. Even if someone picks up your paired phone, all trading switches stay permanently locked out.',
  },
  {
    id: 'ch3',
    num: 3,
    anchor: 'learn-ch-3',
    tocLabel: '3. Read your 4-card scoreboard',
    title: '3. Read your 4-card scoreboard',
    subtitle: 'Understand your whole trading day in 5 seconds from left to right.',
    stageHtml: stageCh3(),
    steps: [
      { cx: 3, cy: 8, zoom: 'gzoom-ml', target: 'ch3-start', click: false, caption: ['Start at Card 1: ', { do: 'Starting Balance' }, ' ($200,000.00) is the baseline your shift is measured against.'] },
      { cx: 3, cy: 11, zoom: 'gzoom-bl', target: 'ch3-rec', click: false, caption: ['If balance dips below baseline, ', { do: 'RECOVERY MODE' }, ' lights up so the AI prioritizes rebuilding first.'] },
      { cx: 3, cy: 14, zoom: 'gzoom-bl', target: 'ch3-offline', click: false, caption: ['Any offline broker like ', { do: "Hugo's Way" }, ' is clearly marked excluded so totals never get distorted.'] },
      { cx: 8, cy: 9, zoom: 'gzoom-mc', target: 'ch3-pl', click: false, caption: ['Check Card 2: ', { do: 'Session P/L' }, ' shows how much you are up or down during the current shift.'] },
      { cx: 13, cy: 9, zoom: 'gzoom-mc', target: 'ch3-vault', click: false, caption: ['Watch Card 3: ', { do: '50% Bank Vault' }, ' sets aside half of closed wins to guard your gains.'] },
      { cx: 18, cy: 9, zoom: 'gzoom-mr', target: 'ch3-clock', click: false, caption: ['Glance at Card 4: the ', { do: '8-Hour Clock' }, ' counts down cleanly to your next trading shift.'] },
    ],
    guideSteps: [
      ['Read ', { do: 'Starting Balance' }, ' first so you know your baseline and whether Recovery Mode is active.'],
      ['Compare ', { do: 'Session P/L' }, ' with ', { do: '50% Bank Vault' }, ' to see how much closed profit is already protected.'],
      ['Watch the ', { do: '8-Hour Clock' }, ' to know when the current trading shift wraps up.'],
    ],
    goodToKnow: 'Half of every closed win is earmarked for your 50% Bank Vault so a choppy afternoon cannot erase a strong morning.',
  },
  {
    id: 'ch4',
    num: 4,
    anchor: 'learn-ch-4',
    tocLabel: '4. Pick your AI brain and speed',
    title: '4. Pick your AI brain and speed',
    subtitle: 'Switch between cloud and local backup brains without ever slowing down emergency stop-losses.',
    stageHtml: stageCh4(),
    steps: [
      { cx: 5, cy: 7, zoom: 'gzoom-tl', target: 'ch4-claude', click: true, caption: ['Click ', { do: '#1 Claude Fable 5.2' }, ' for your primary high-reasoning market brain.'] },
      { cx: 15, cy: 7, zoom: 'gzoom-tr', target: 'ch4-qwen', click: true, caption: ['Keep ', { do: '#9 Qwen 3 0.6B' }, ' ready as your local offline backup brain if cloud internet ever hiccups.'] },
      { cx: 5, cy: 12, zoom: 'gzoom-bl', target: 'ch4-auto', click: true, caption: ['Choose ', { do: 'Auto (2-Speed)' }, ' for fast checks on routine bars and deeper analysis on big setups.'] },
      { cx: 9, cy: 12, zoom: 'gzoom-bc', target: 'ch4-deep', click: true, caption: ['Pick ', { do: 'Deep (High)' }, ' when you want maximum reasoning before entering complex sessions.'] },
      { cx: 16, cy: 12, zoom: 'gzoom-br', target: 'ch4-reflex', click: false, caption: ['Notice the green ', { do: '50ms Reflex Stop-Loss' }, ' badge — it runs on its own fast emergency lane.'] },
    ],
    guideSteps: [
      ['Pick ', { do: '#1 Claude Fable 5.2' }, ' for daily trading or switch to ', { do: '#9 Qwen 3 0.6B' }, ' for local air-gapped backup.'],
      ['Select ', { do: 'Auto (2-Speed)' }, ' unless you specifically want ', { do: 'Deep (High)' }, ' thinking on every signal.'],
      ['Confirm the ', { do: '50ms Reflex Stop-Loss' }, ' pill stays green.'],
    ],
    goodToKnow: 'Choosing Deep thinking NEVER delays a stop-loss. The 50ms Reflex protection track runs completely separately from the AI brain.',
  },
  {
    id: 'ch5',
    num: 5,
    anchor: 'learn-ch-5',
    tocLabel: '5. Control risk on the Rainbow Dial',
    title: '5. Control risk on the Rainbow Dial',
    subtitle: 'See why your home button can say 0.60% while the live risk badge shows 0.95% — just like cruise control.',
    stageHtml: stageCh5(),
    steps: [
      { cx: 10, cy: 11, zoom: 'gzoom-mc', target: 'ch5-base', click: false, caption: ['The white ', { do: 'BASE 0.60%' }, ' knob is your home cruise-control speed set on Balanced.'] },
      { cx: 8, cy: 14, zoom: 'gzoom-bc', target: 'ch5-p-bal', click: true, caption: ['Notice ', { do: 'Balanced 0.60%' }, ' stays highlighted gold because it is your chosen home setting.'] },
      { cx: 7, cy: 5, zoom: 'gzoom-tc', target: 'ch5-strong', click: true, caption: ['Click ', { do: 'Strong Trend' }, ' and watch the glowing ', { do: 'AI LIVE 0.95%' }, ' diamond glide right on the rainbow bar.'] },
      { cx: 14, cy: 14, zoom: 'gzoom-br', target: 'ch5-p-hi', click: false, caption: ['The ', { do: 'High Risk 0.95%' }, ' card lights up with an ', { do: 'AI LIVE' }, ' tag so you see the boosted live risk at a glance.'] },
      { cx: 3, cy: 8, zoom: 'gzoom-tl', target: 'ch5-chop', click: true, caption: ['Click ', { do: 'Chop' }, ' and watch the glowing diamond glide left to ', { do: 'AI LIVE 0.35%' }, ' to protect you in bumpy weather.'] },
      { cx: 17, cy: 5, zoom: 'gzoom-tr', target: 'ch5-toggle', click: true, caption: ['Flip ', { do: 'AI Discretion: OFF' }, ' whenever you want the diamond to lock straight onto ', { do: 'LOCKED 0.60%' }, '.'] },
      { cx: 4, cy: 5, zoom: 'gzoom-tl', target: 'ch5-readout', click: false, caption: ['Now the top readout matches ', { do: '0.60%' }, ' exactly — zero automatic boosts or cuts until you turn AI Discretion back ON.'] },
    ],
    guideSteps: [
      ['Click any preset like ', { do: 'Balanced 0.60%' }, ' to set your stationary white BASE pin.'],
      ['Leave ', { do: 'AI Discretion: ON' }, ' if you want the glowing diamond to step up in Strong Trends (0.95%) and step down in Chop (0.35%).'],
      ['Watch the pink ', { do: 'AI LIVE' }, ' badge to see which risk level the AI is actually using right now.'],
      ['Flip ', { do: 'AI Discretion: OFF' }, ' anytime to lock live risk strictly onto your white BASE pin.'],
    ],
    goodToKnow: 'Seeing Balanced 0.60% selected while the top readout says 0.95% is NOT a bug — 0.60% is your home setting, and 0.95% is the live AI speed with AI Discretion turned ON.',
  },
  {
    id: 'ch6',
    num: 6,
    anchor: 'learn-ch-6',
    tocLabel: '6. Practice High-Growth vs. real rules',
    title: '6. Practice High-Growth vs. real rules',
    subtitle: 'Know the hard line between the 5% practice gym and strict real-money safety walls.',
    stageHtml: stageCh6(),
    steps: [
      { cx: 5, cy: 7, zoom: 'gzoom-ml', target: 'ch6-hg', click: false, caption: ['The purple ', { do: 'DEMO High-Growth Gym' }, ' lets you stress-test strategies up to 5.00% risk per trade.'] },
      { cx: 5, cy: 10, zoom: 'gzoom-ml', target: 'ch6-zero', click: false, caption: ['Confirm the ', { do: '$0.00 real cash at risk' }, ' pill — High-Growth is strictly for play-money practice.'] },
      { cx: 5, cy: 13, zoom: 'gzoom-bl', target: 'ch6-off', click: true, caption: ['Click ', { do: 'Disable High-Growth Mode' }, ' anytime to snap right back to standard conservative limits.'] },
      { cx: 15, cy: 8, zoom: 'gzoom-mr', target: 'ch6-wall1', click: false, caption: ['On real money, ', { do: 'Max Risk / Trade' }, ' is hard-capped at 1.00% and cannot be bypassed.'] },
      { cx: 15, cy: 11, zoom: 'gzoom-mr', target: 'ch6-wall2', click: false, caption: ['A second hard wall locks ', { do: 'Max Drawdown' }, ' at 10.00% to protect your capital.'] },
    ],
    guideSteps: [
      ['Use ', { do: 'DEMO High-Growth Gym' }, ' only on practice accounts to test faster compounding.'],
      ['Click ', { do: 'Disable High-Growth Mode' }, ' to return to normal 1.00% risk limits immediately.'],
      ['Verify ', { do: 'Real-Money Hard Walls' }, ' stay enforced at 1.00% per trade and 10.00% max drawdown.'],
    ],
    goodToKnow: 'The 5% High-Growth switch is mechanically impossible to enable on a real-cash account. Real money always stays behind the 1% / 10% walls.',
  },
  {
    id: 'ch7',
    num: 7,
    anchor: 'learn-ch-7',
    tocLabel: '7. Compounding, 2x House Money, and News Shield',
    title: '7. Compounding, 2x House Money, and News Shield',
    subtitle: 'Decide how wins grow your account, when to pull your original seed out, and how news spikes get blocked.',
    stageHtml: stageCh7(),
    steps: [
      { cx: 4, cy: 7, zoom: 'gzoom-tl', target: 'ch7-full', click: true, caption: ['Click ', { do: '100% Full Compound' }, ' to reinvest every closed dollar back into faster growth.'] },
      { cx: 10, cy: 7, zoom: 'gzoom-tc', target: 'ch7-split', click: true, caption: ['Or pick ', { do: '50% / 50% Balanced Split' }, ' to bank half of every win while compounding the other half.'] },
      { cx: 5, cy: 12, zoom: 'gzoom-bl', target: 'ch7-house', click: false, caption: ['Track the ', { do: '2x House Money' }, ' bar: once balance doubles, you can pull your original money out.'] },
      { cx: 15, cy: 12, zoom: 'gzoom-br', target: 'ch7-news', click: false, caption: ['Watch ', { do: 'News Shock Shield' }, ' — before high-impact releases like US CPI, new entries pause automatically.'] },
      { cx: 10, cy: 7, zoom: 'gzoom-wide', target: 'ch7-split', click: false, caption: ['Check this panel once a week to confirm your profit-split goal still fits your plan.'] },
    ],
    guideSteps: [
      ['Choose ', { do: '50% / 50% Balanced Split' }, ' for steady protection or ', { do: '100% Full Compound' }, ' for maximum practice growth.'],
      ['Follow the ', { do: '2x House Money' }, ' progress bar toward pulling your starting seed back to safety.'],
      ['Leave ', { do: 'News Shock Shield' }, ' active so sudden economic news spikes cannot ambush open entries.'],
    ],
    goodToKnow: '"House Money" means your original starting cash is safely back in your pocket — every future trade uses only earned profits.',
  },
  {
    id: 'ch8',
    num: 8,
    anchor: 'learn-ch-8',
    tocLabel: '8. Read Equity, Balance, and the 80/12/8 Vault',
    title: '8. Read Equity, Balance, and the 80/12/8 Vault',
    subtitle: 'Know the difference between closed Balance and live Equity, plus how 80% of capital stays outside any broker.',
    stageHtml: stageCh8(),
    steps: [
      { cx: 3, cy: 6, zoom: 'gzoom-tl', target: 'ch8-bal', click: false, caption: ['Read ', { do: 'Balance' }, ' ($200,000) — that is your settled money from finished trades only.'] },
      { cx: 8, cy: 6, zoom: 'gzoom-tc', target: 'ch8-open', click: false, caption: ['Check ', { do: 'Open P/L' }, ' (+$310) — that is the live profit or loss on trades still running right now.'] },
      { cx: 13, cy: 6, zoom: 'gzoom-tc', target: 'ch8-eq', click: false, caption: ['Watch ', { do: 'Equity' }, ' ($200,310) — Balance plus Open P/L is the true value of your account this second.'] },
      { cx: 18, cy: 6, zoom: 'gzoom-tr', target: 'ch8-real', click: false, caption: ['Check ', { do: 'Realized' }, ' (+$1,420) for locked-in closed gains this shift.'] },
      { cx: 10, cy: 11, zoom: 'gzoom-mc', target: 'ch8-split', click: false, caption: ['Review the ', { do: '80 / 12 / 8 Vault Split' }, ': 80% stays offline in Safe Harbor, 12% in Primary, 8% in Failover.'] },
      { cx: 16, cy: 14, zoom: 'gzoom-br', target: 'ch8-arm', click: false, caption: ['All 5 gates must turn green before ', { do: 'Two-Key Live Arming' }, ' can ever unlock real cash.'] },
    ],
    guideSteps: [
      ['Always read ', { do: 'Equity' }, ' (not just Balance) to see what your account is worth right this second.'],
      ['Keep ', { do: '80% Safe Harbor' }, ' outside the broker so no single venue ever holds your whole nest egg.'],
      ['Verify ', { do: '5 / 5 Readiness Gates' }, ' stay green before ever considering real-money arming.'],
    ],
    goodToKnow: 'Equity moves every second while a trade is open; Balance only updates after a trade closes.',
  },
  {
    id: 'ch9',
    num: 9,
    anchor: 'learn-ch-9',
    tocLabel: '9. Use the 4 brake pedals and 161-point gate',
    title: '9. Use the 4 brake pedals and 161-point gate',
    subtitle: 'Know which brake slows down gently, which stops everything immediately, and how the 0.55 safety valve guards every entry.',
    stageHtml: stageCh9(),
    steps: [
      { cx: 3, cy: 8, zoom: 'gzoom-ml', target: 'ch9-pause', click: true, caption: ['Click ', { do: 'Pause AI new risk' }, ' for a gentle tap — no new trades open, while existing stops stay active.'] },
      { cx: 8, cy: 8, zoom: 'gzoom-ml', target: 'ch9-resume', click: true, caption: ['Ready to continue? Click ', { do: 'Resume AI loop' }, ' to let the AI watch for fresh setups again.'] },
      { cx: 3, cy: 12, zoom: 'gzoom-bl', target: 'ch9-stop', click: true, caption: ['Click ', { do: 'Stop AI trader' }, ' to turn off the automated trading loop completely.'] },
      { cx: 8, cy: 12, zoom: 'gzoom-bl', target: 'ch9-close', click: true, caption: ['Only in a true emergency, click ', { do: 'Emergency close all' }, ' to flatten every open position immediately.'] },
      { cx: 15, cy: 8, zoom: 'gzoom-mr', target: 'ch9-hud', click: false, caption: ['Inspect the ', { do: '161-Param Safety Valve HUD' }, ' — every candidate trade is scored across 161 checks.'] },
      { cx: 18, cy: 8, zoom: 'gzoom-mr', target: 'ch9-pass', click: false, caption: ['Only setups scoring at or above ', { do: '0.55 PASS' }, ' are allowed through; anything weaker is blocked automatically.'] },
    ],
    guideSteps: [
      ['Use ', { do: 'Pause AI new risk' }, ' when you want a breather without closing good open trades early.'],
      ['Use ', { do: 'Resume AI loop' }, ' when market weather clears and you want scanning resumed.'],
      ['Keep ', { do: 'Emergency close all' }, ' strictly for urgent flattening of every open order.'],
      ['Watch the ', { do: '0.55 Safety Valve' }, ' score — anything under 0.55 is rejected automatically.'],
    ],
    goodToKnow: 'Pausing is like taking your foot off the gas; Emergency Close All is slamming the emergency brake at 60 mph.',
  },
  {
    id: 'ch10',
    num: 10,
    anchor: 'learn-ch-10',
    tocLabel: '10. Read live candles and the 20-Market Radar',
    title: '10. Read live candles and the 20-Market Radar',
    subtitle: 'Read price movement at a glance and click any of the 20 watched markets to inspect its chart.',
    stageHtml: stageCh10(),
    steps: [
      { cx: 5, cy: 11, zoom: 'gzoom-ml', target: 'ch10-candles', click: false, caption: ['Look at the ', { do: 'M5 candles' }, ': each bar shows 5 minutes of price — green finished higher, red finished lower.'] },
      { cx: 3, cy: 9, zoom: 'gzoom-ml', target: 'ch10-tp', click: false, caption: ['Follow the top green ', { do: 'TAKE_PROFIT' }, ' line to see where the trade aims to lock in a win.'] },
      { cx: 3, cy: 14, zoom: 'gzoom-bl', target: 'ch10-stop', click: false, caption: ['Check the bottom red ', { do: 'STOP' }, ' line — that is your automatic safety net if price turns against you.'] },
      { cx: 9, cy: 6, zoom: 'gzoom-tc', target: 'ch10-quad', click: true, caption: ['Click ', { do: 'Quad' }, ' to view 4 markets side by side, or ', { do: 'Single' }, ' for one big focused chart.'] },
      { cx: 14, cy: 8, zoom: 'gzoom-mr', target: 'ch10-idx', click: true, caption: ['In the 20-Market Radar, click ', { do: 'Indices' }, ', Forex, Metals, or ', { do: 'Held' }, ' to filter the list.'] },
      { cx: 15, cy: 11, zoom: 'gzoom-mr', target: 'ch10-row', click: true, caption: ['Click any market row like ', { do: 'XAUUSD' }, ' to load its live candles immediately.'] },
    ],
    guideSteps: [
      ['Read green bars as price rising over 5 minutes and red bars as price falling.'],
      ['Check the painted ', { do: 'ENTRY' }, ', ', { do: 'STOP' }, ', and ', { do: 'TAKE_PROFIT' }, ' lines right on the chart.'],
      ['Switch between ', { do: 'Single' }, ' and ', { do: 'Quad' }, ' chart layouts whenever you want more detail.'],
      ['Use the ', { do: '20-Market Radar' }, ' tabs (', { do: 'Held' }, ', Indices, Forex) and click any row to inspect it.'],
    ],
    goodToKnow: 'Clicking any row in the 20-Market Radar only changes what chart you are viewing — it never places a trade.',
  },
  {
    id: 'ch11',
    num: 11,
    anchor: 'learn-ch-11',
    tocLabel: '11. Compare 5 Parallel Tiers and Option B $5k',
    title: '11. Compare 5 Parallel Tiers and Option B $5k',
    subtitle: 'See how the exact same strategy behaves on a $300 starter account up to a $300,000 account and Micro Futures.',
    stageHtml: stageCh11(),
    steps: [
      { cx: 10, cy: 9, zoom: 'gzoom-mc', target: 'ch11-tiers', click: false, caption: ['Compare all ', { do: '5 Parallel Practice Tiers' }, ' ($300 to $300,000) running the exact same signals side by side.'] },
      { cx: 10, cy: 9, zoom: 'gzoom-mc', target: 'ch11-t5k', click: true, caption: ['Inspect the ', { do: '$5,000 tier' }, ' to check whether returns stay healthy after real small-account lot sizing.'] },
      { cx: 16, cy: 5, zoom: 'gzoom-tr', target: 'ch11-repl', click: false, caption: ['Notice ', { do: 'Auto-Replenish <= 70%' }, ' — demo accounts refill cleanly if a stress test drains below 70%.'] },
      { cx: 6, cy: 14, zoom: 'gzoom-bl', target: 'ch11-optb', click: false, caption: ['Review ', { do: 'Option B · $5,000.00 Micro Futures Proof' }, ' for real fee and margin behavior.'] },
      { cx: 16, cy: 13, zoom: 'gzoom-br', target: 'ch11-micros', click: false, caption: ['Check all four micro contracts: ', { do: 'MNQ, MYM, MES, and MGC' }, '.'] },
    ],
    guideSteps: [
      ['Compare the ', { do: '5 Parallel Tiers' }, ' to make sure small accounts perform just as cleanly as large ones.'],
      ['Watch the ', { do: 'Auto-Replenish <= 70%' }, ' badge on practice accounts.'],
      ['Check ', { do: 'Option B $5,000.00' }, ' (', { do: 'MNQ, MYM, MES, MGC' }, ') to verify real broker fee impact.'],
    ],
    goodToKnow: 'Testing $300 next to $300,000 prevents nasty surprises: a strategy that relies on huge accounts shows its weaknesses immediately on small tiers.',
  },
  {
    id: 'ch12',
    num: 12,
    anchor: 'learn-ch-12',
    tocLabel: '12. Coach the AI Strategy Lab and leave notes',
    title: '12. Coach the AI Strategy Lab and leave notes',
    subtitle: 'See how losing plays pause themselves, how new ideas earn promotion over 30 shadow trades, and how to pin coaching notes.',
    stageHtml: stageCh12(),
    steps: [
      { cx: 5, cy: 7, zoom: 'gzoom-tl', target: 'ch12-active', click: false, caption: ['Watch your ', { do: 'ACTIVE' }, ' strategies — winning playbooks stay live and earn capital automatically.'] },
      { cx: 6, cy: 9, zoom: 'gzoom-ml', target: 'ch12-quar', click: false, caption: ['After repeated losses, weak plays enter ', { do: 'AUTO-QUARANTINED' }, ' so they stop bleeding money.'] },
      { cx: 6, cy: 11, zoom: 'gzoom-ml', target: 'ch12-shadow', click: false, caption: ['New strategy ideas train in the ', { do: 'Shadow Incubator (30/30)' }, ' before touching live risk.'] },
      { cx: 15, cy: 8, zoom: 'gzoom-mr', target: 'ch12-head', click: true, caption: ['Type a short headline in the ', { do: 'Two-Way Field Notebook' }, ' (for example, "Avoid Friday late chop").'] },
      { cx: 15, cy: 11, zoom: 'gzoom-mr', target: 'ch12-body', click: true, caption: ['Add your plain-English observation in the ', { do: 'note box' }, '.'] },
      { cx: 15, cy: 14, zoom: 'gzoom-br', target: 'ch12-pin', click: true, caption: ['Click ', { do: 'Pin Note to AI Memory' }, ' — the green ', { do: 'PINNED FOR AI' }, ' badge confirms the AI will read it every cycle.'] },
      { cx: 5, cy: 14, zoom: 'gzoom-bl', target: 'ch12-flow', click: true, caption: ['Click ', { do: '+1 Win' }, ' or ', { do: '+5 Wins' }, ' on the Money Flow simulator to preview how profits split into your vault.'] },
    ],
    guideSteps: [
      ['Check which strategies are ', { do: 'ACTIVE' }, ', ', { do: 'AUTO-QUARANTINED' }, ', or graduating from ', { do: 'Shadow 30/30' }, '.'],
      ['Write a headline and plain-English coaching lesson in the ', { do: 'Two-Way Field Notebook' }, '.'],
      ['Click ', { do: 'Pin Note to AI Memory' }, ' and confirm the ', { do: 'PINNED FOR AI' }, ' badge lights up.'],
      ['Test vault payouts safely using ', { do: '+1 Win' }, ' and ', { do: '+5 Wins' }, '.'],
    ],
    goodToKnow: 'Pinning a note leaves a permanent coaching sticky note inside the AI\'s memory — and the AI leaves notes back explaining why it paused or promoted a playbook.',
  },
  {
    id: 'ch13',
    num: 13,
    anchor: 'learn-ch-13',
    tocLabel: '13. Check receipts in Review and ask the Explainer',
    title: '13. Check receipts in Review and ask the Explainer',
    subtitle: 'Verify the exact 4-step paper trail behind any trade, and ask the floating Explainer whenever a screen feels unfamiliar.',
    stageHtml: stageCh13(),
    steps: [
      { cx: 7, cy: 2, zoom: 'gzoom-tc', target: 'tab-review', click: true, caption: ['Click ', { do: '02 Review' }, ' in the top navigation bar to open your verifiable trade history.'] },
      { cx: 5, cy: 8, zoom: 'gzoom-ml', target: 'ch13-s1', click: false, caption: ['Follow the 4-stage receipt from ', { do: '1. Signal' }, ' and ', { do: '2. 161-Pt Gate' }, ' down to ', { do: '4. Broker Fill' }, '.'] },
      { cx: 13, cy: 8, zoom: 'gzoom-mr', target: 'ch13-open', click: true, caption: ['On any page, click the floating ', { do: 'Explainer' }, ' button to open your plain-English guide.'] },
      { cx: 16, cy: 8, zoom: 'gzoom-mr', target: 'ch13-ask', click: true, caption: ['Tap ', { do: 'What am I looking at?' }, ' for an instant calm summary of the current screen.'] },
      { cx: 18, cy: 8, zoom: 'gzoom-mr', target: 'ch13-mic', click: true, caption: ['Or click ', { do: 'Talk (Mic)' }, ' to ask a question out loud and hear the answer spoken back.'] },
    ],
    guideSteps: [
      ['Open ', { do: '02 Review' }, ' to inspect the full 4-stage paper trail for any trade.'],
      ['Click ', { do: 'Explainer' }, ' whenever you see a number or badge you do not recognize.'],
      ['Tap ', { do: 'What am I looking at?' }, ' or ', { do: 'Talk (Mic)' }, ' for instant plain-English help.'],
    ],
    goodToKnow: 'You never have to memorize trading vocabulary. Every decision leaves a 4-stage receipt in 02 Review, and the Explainer can translate any panel on demand.',
  },
];

export const LEARN_PLAYERS = [LEARN_TOUR, ...LEARN_CHAPTERS];

// Preserve exported alias for backwards compatibility with earlier modules/tests.
export const LEARN_EPISODES = LEARN_CHAPTERS;

export const LEARN_PLAYER_MAP = Object.fromEntries(LEARN_PLAYERS.map((p) => [p.id, p]));

export const LEARN_SHORTCUTS = [
  { keys: ['←', '→'], where: 'Inside any animated demo', what: 'Step backward or forward one frame at a time' },
  { keys: ['Space'], where: 'When a demo frame is focused', what: 'Play or pause the animated walkthrough' },
  { keys: ['Home', 'End'], where: 'Inside any animated demo', what: 'Jump straight to Step 1 or the final step' },
  { keys: ['Tab'], where: 'Anywhere in CAS Forex', what: 'Move keyboard focus cleanly to the next button' },
  { keys: ['Esc'], where: 'When a dialog or drawer is open', what: 'Close the popup or QR drawer immediately' },
  { keys: ['Ctrl', 'P'], where: 'On this 04 Learn page', what: 'Print or save the entire visual handbook as a PDF' },
];

export const LEARN_BRAKE_QUICK_REF = [
  { pedal: 'Pause AI new risk', urgency: 'Soft tap', effect: 'Stops fresh entries; open stop-losses stay armed.' },
  { pedal: 'Resume AI loop', urgency: 'All clear', effect: 'Lets the AI scan markets for valid >= 0.55 setups again.' },
  { pedal: 'Stop AI trader', urgency: 'Full halt', effect: 'Turns off the autonomous loop until you restart it.' },
  { pedal: 'Emergency close all', urgency: 'Panic stop', effect: 'Flattens every open position immediately.' },
];

export const LEARN_NOT_REAL_ITEMS = [
  { lead: 'Animated drawings, not live broker video.', body: 'Every 640 × 360 player on this page is a lightweight miniature drawing of CAS Forex, not a screen recording of a real account.' },
  { lead: 'Sample balances and trades.', body: 'Numbers like $200,000.00 Starting Balance, +$1,420.00 Session P/L, and sample XAUUSD candles are pretend teaching figures.' },
  { lead: 'Clicking inside demos never touches your money.', body: 'Pressing Play, Next, or Speak on this page cannot unlock your cockpit, move a risk dial, or place any demo or live order.' },
  { lead: 'Real controls only live in 01 Operate.', body: 'Whenever you want to inspect real live numbers or change a real setting, click Open Cockpit at the top of the page.' },
];

export function createDefaultLearnState() {
  return {
    playerSteps: {},
    playingPlayerId: null,
    speakSteps: false,
  };
}

function getStepIndex(learnState, player) {
  const raw = Number(learnState?.playerSteps?.[player.id] ?? 0);
  if (!Number.isFinite(raw)) return 0;
  return Math.max(0, Math.min(player.steps.length - 1, Math.trunc(raw)));
}

function renderPlayer(player, learnState) {
  const stepIdx = getStepIndex(learnState, player);
  const step = player.steps[stepIdx];
  const total = player.steps.length;
  const isPlaying = learnState?.playingPlayerId === player.id;
  const isSpeaking = Boolean(learnState?.speakSteps);
  const zoomCls = step.zoom || 'gzoom-full';
  const cxCls = `gcx-${step.cx}`;
  const cyCls = `gcy-${step.cy}`;

  return `
    <div class="gplayer" id="gplayer-${escapeHtml(player.id)}" data-gplayer="${escapeHtml(player.id)}" data-step="${stepIdx}" data-step-count="${total}" tabindex="0" role="region" aria-label="${escapeHtml(player.title)} interactive demo">
      <div class="gplayer-head">
        <span>Animated demo · not a screen recording</span>
        <span class="gplayer-total">${total} steps</span>
      </div>
      <div class="gstagewrap">
        <div class="gstage">
          <div class="gworld ${zoomCls}" data-gworld="true">
            ${player.stageHtml}
            <span class="gring ${cxCls} ${cyCls}${step.click ? ' is-click' : ''}" data-gring="true" aria-hidden="true"></span>
            <span class="gcursor ${cxCls} ${cyCls}" data-gcursor="true" aria-hidden="true">${CURSOR_SVG}</span>
          </div>
        </div>
      </div>
      <div class="gcapbar" aria-live="polite">
        ${player.steps.map((s, idx) => `<p class="gcap-step" data-gcap-step="${idx}" data-gspeak="${escapeHtml(partsToSpeech(s.caption))}"${idx === stepIdx ? '' : ' hidden'}>${renderParts(s.caption)}</p>`).join('')}
      </div>
      <div class="gctrl">
        <div class="gctrl-left">
          <button type="button" class="gctrl-btn" data-gplayer-back="${escapeHtml(player.id)}"${stepIdx === 0 ? ' disabled' : ''}>Back</button>
          <button type="button" class="gctrl-btn gctrl-play" data-gplayer-play="${escapeHtml(player.id)}" aria-pressed="${isPlaying ? 'true' : 'false'}">${isPlaying ? 'Pause' : 'Play'}</button>
          <button type="button" class="gctrl-btn" data-gplayer-next="${escapeHtml(player.id)}"${stepIdx >= total - 1 ? ' disabled' : ''}>Next</button>
          <button type="button" class="gctrl-btn gctrl-speak${isSpeaking ? ' is-on' : ''}" data-gplayer-speak="${escapeHtml(player.id)}" aria-pressed="${isSpeaking ? 'true' : 'false'}">${isSpeaking ? 'Speak: ON' : 'Speak: OFF'}</button>
        </div>
        <div class="gctrl-right">
          <div class="gdots" role="group" aria-label="Choose a demo step">
            ${player.steps.map((_, idx) => `<button type="button" class="gdot${idx === stepIdx ? ' is-active' : ''}" data-gplayer-dot="${escapeHtml(player.id)}" data-gplayer-step="${idx}" aria-label="Step ${idx + 1} of ${total}"${idx === stepIdx ? ' aria-current="step"' : ''}><span class="gdot-pip" aria-hidden="true"></span></button>`).join('')}
          </div>
          <span class="gcounter" data-gplayer-counter="${escapeHtml(player.id)}">Step ${stepIdx + 1} / ${total}</span>
        </div>
      </div>
    </div>`;
}

export function patchLearnPlayerInPlace(root, playerId, stepIndex, opts = {}) {
  if (!root) return false;
  const playerSpec = LEARN_PLAYER_MAP[playerId];
  if (!playerSpec) return false;
  const el = root.querySelector(`[data-gplayer="${playerId}"]`);
  if (!el) return false;
  const total = playerSpec.steps.length;
  const idx = Math.max(0, Math.min(total - 1, Math.trunc(Number(stepIndex) || 0)));
  const step = playerSpec.steps[idx];

  el.setAttribute('data-step', String(idx));

  // Toggle multi-scene visibility if present
  const scenes = el.querySelectorAll('[data-gscene]');
  if (scenes.length > 0 && step.scene) {
    for (const sc of scenes) {
      sc.hidden = sc.getAttribute('data-gscene') !== step.scene;
    }
  }

  // Update active highlight target
  for (const t of el.querySelectorAll('[data-gtarget]')) {
    t.classList.toggle('is-hl', t.getAttribute('data-gtarget') === step.target);
  }

  // Update camera zoom class on .gworld
  const world = el.querySelector('[data-gworld="true"]');
  if (world) {
    for (const c of Array.from(world.classList)) {
      if (c.startsWith('gzoom-')) world.classList.remove(c);
    }
    world.classList.add(step.zoom || 'gzoom-full');
  }

  // Update cursor & pulsing ring grid position classes
  const cursor = el.querySelector('[data-gcursor="true"]');
  const ring = el.querySelector('[data-gring="true"]');
  for (const node of [cursor, ring]) {
    if (!node) continue;
    for (const c of Array.from(node.classList)) {
      if (c.startsWith('gcx-') || c.startsWith('gcy-')) node.classList.remove(c);
    }
    node.classList.add(`gcx-${step.cx}`, `gcy-${step.cy}`);
  }
  if (ring) {
    ring.classList.toggle('is-click', Boolean(step.click));
  }

  // Toggle pre-rendered caption steps cleanly
  for (const cap of el.querySelectorAll('[data-gcap-step]')) {
    cap.hidden = Number(cap.getAttribute('data-gcap-step')) !== idx;
  }

  // Update dots, counter, and Back/Next disabled states
  for (const dot of el.querySelectorAll(`[data-gplayer-dot="${playerId}"]`)) {
    const active = Number(dot.getAttribute('data-gplayer-step')) === idx;
    dot.classList.toggle('is-active', active);
    if (active) dot.setAttribute('aria-current', 'step');
    else dot.removeAttribute('aria-current');
  }
  const counter = el.querySelector(`[data-gplayer-counter="${playerId}"]`);
  if (counter) counter.textContent = `Step ${idx + 1} / ${total}`;

  const backBtn = el.querySelector(`[data-gplayer-back="${playerId}"]`);
  if (backBtn) backBtn.disabled = idx === 0;
  const nextBtn = el.querySelector(`[data-gplayer-next="${playerId}"]`);
  if (nextBtn) nextBtn.disabled = idx >= total - 1;

  if (typeof opts.playing === 'boolean') {
    const playBtn = el.querySelector(`[data-gplayer-play="${playerId}"]`);
    if (playBtn) {
      playBtn.textContent = opts.playing ? 'Pause' : 'Play';
      playBtn.setAttribute('aria-pressed', opts.playing ? 'true' : 'false');
    }
  }
  if (typeof opts.speaking === 'boolean') {
    for (const spBtn of root.querySelectorAll('[data-gplayer-speak]')) {
      spBtn.textContent = opts.speaking ? 'Speak: ON' : 'Speak: OFF';
      spBtn.setAttribute('aria-pressed', opts.speaking ? 'true' : 'false');
      spBtn.classList.toggle('is-on', opts.speaking);
    }
  }
  return true;
}

export function getLearnStepSpeechText(playerId, stepIndex) {
  const playerSpec = LEARN_PLAYER_MAP[playerId];
  if (!playerSpec) return '';
  const idx = Math.max(0, Math.min(playerSpec.steps.length - 1, Math.trunc(Number(stepIndex) || 0)));
  return partsToSpeech(playerSpec.steps[idx].caption);
}

export function syncAllLearnPlayersInPlace(root, learnState) {
  if (!root) return;
  for (const p of LEARN_PLAYERS) {
    patchLearnPlayerInPlace(root, p.id, getStepIndex(learnState, p), {
      playing: learnState?.playingPlayerId === p.id,
      speaking: Boolean(learnState?.speakSteps),
    });
  }
}

export function renderLearnGuidePage(state = {}) {
  const learnState = { ...createDefaultLearnState(), ...(state.learnGuide ?? {}) };

  const tocItems = [
    { id: LEARN_TOUR.anchor, label: LEARN_TOUR.title },
    ...LEARN_CHAPTERS.map((c) => ({ id: c.anchor, label: c.tocLabel })),
    { id: 'learn-shortcuts', label: 'Keyboard and brake shortcuts' },
    { id: 'learn-not-real', label: 'What on this page is not real' },
  ];

  return `
  <article class="gpage" data-learn-guide="true" data-learn-schema="${LEARN_GUIDE_SCHEMA}">
    <header class="ghero">
      <h1>How to use CAS Forex</h1>
      <p class="glead">CAS Forex watches 20 markets, checks every trade against a 161-point safety gate, and keeps your money locked until you say go. This page walks you through it, one task at a time.</p>
      <div class="ghero-actions">
        <a class="gbtn gbtn-primary" href="#operate">Open Cockpit</a>
        <button type="button" class="gbtn gbtn-outline" data-learn-jump="${LEARN_TOUR.anchor}">Watch the 60-second tour</button>
        <button type="button" class="gbtn gbtn-ghost" data-learn-print="true">Save as PDF</button>
      </div>
    </header>

    <div class="glegend" role="note" aria-label="How to read this guide">
      <span class="glegend-item"><span class="gdo">Glowing gold words</span> = do this</span>
      <span class="glegend-sep" aria-hidden="true">·</span>
      <span class="glegend-item">Plain text = what you'll see</span>
      <span class="glegend-sep" aria-hidden="true">·</span>
      <span class="glegend-item"><span class="ginfo-pill">Blue boxes</span> = good to know</span>
    </div>

    <nav class="gtoc" aria-label="Guide table of contents">
      ${tocItems.map((item) => `<button type="button" class="gtoc-link" data-learn-jump="${escapeHtml(item.id)}">${escapeHtml(item.label)}</button>`).join('')}
    </nav>

    <section class="gsec" id="${LEARN_TOUR.anchor}">
      <h2>${escapeHtml(LEARN_TOUR.title)}</h2>
      <p class="gsub">${escapeHtml(LEARN_TOUR.subtitle)}</p>
      ${renderPlayer(LEARN_TOUR, learnState)}
    </section>

    ${LEARN_CHAPTERS.map((ch) => `
      <section class="gsec" id="${escapeHtml(ch.anchor)}">
        <h2>${escapeHtml(ch.title)}</h2>
        <p class="gsub">${escapeHtml(ch.subtitle)}</p>
        ${renderPlayer(ch, learnState)}
        <ol class="gsteps">
          ${ch.guideSteps.map((parts) => `<li>${renderParts(parts)}</li>`).join('')}
        </ol>
        <aside class="ginfo" aria-label="Good to know">
          <strong class="ginfo-title">Good to know</strong>
          <p>${escapeHtml(ch.goodToKnow)}</p>
        </aside>
      </section>
    `).join('')}

    <section class="gsec" id="learn-shortcuts">
      <h2>Keyboard and brake shortcuts</h2>
      <p class="gsub">Step through demos with your keyboard, and know which emergency pedal to reach for first.</p>
      <div class="gtable-wrap">
        <table class="gtable">
          <thead>
            <tr><th>Keys</th><th>Where</th><th>What it does</th></tr>
          </thead>
          <tbody>
            ${LEARN_SHORTCUTS.map((row) => `
              <tr>
                <td>${row.keys.map((k) => `<kbd class="gkbd">${escapeHtml(k)}</kbd>`).join(' <span class="gkbd-plus">+</span> ')}</td>
                <td>${escapeHtml(row.where)}</td>
                <td>${escapeHtml(row.what)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
      <div class="gtable-wrap gm-mt">
        <table class="gtable">
          <thead>
            <tr><th>Brake pedal</th><th>Strength</th><th>What happens immediately</th></tr>
          </thead>
          <tbody>
            ${LEARN_BRAKE_QUICK_REF.map((b) => `
              <tr>
                <td><strong>${escapeHtml(b.pedal)}</strong></td>
                <td>${escapeHtml(b.urgency)}</td>
                <td>${escapeHtml(b.effect)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </section>

    <section class="gsec" id="learn-not-real">
      <h2>What on this page is not real</h2>
      <p class="gsub">Every interactive demo above is a safe classroom mockup so you can click freely without worry.</p>
      <ul class="gnotreal">
        ${LEARN_NOT_REAL_ITEMS.map((item) => `<li><strong>${escapeHtml(item.lead)}</strong> ${escapeHtml(item.body)}</li>`).join('')}
      </ul>
      <div class="gfooter-cta">
        <a class="gbtn gbtn-primary" href="#operate">Open Cockpit</a>
        <button type="button" class="gbtn gbtn-outline" data-learn-jump="${LEARN_TOUR.anchor}">Back to top tour</button>
      </div>
    </section>
  </article>`;
}
