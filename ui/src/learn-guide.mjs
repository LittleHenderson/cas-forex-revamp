// Update 50: Beginner-Friendly "04 Learn" How-To & 10-Episode Video Walkthrough Studio.
// Strict-CSP: zero unsafe DOM HTML setters, zero inline CSS attributes,
// zero network calls, zero trading authority — safe even when locked or on paired phones.

export const LEARN_GUIDE_SCHEMA = 'cas-forex.learn-guide/1';

export function escapeLearnHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

export const GOLDEN_SAFETY_RULES = Object.freeze([
  Object.freeze({
    num: '01',
    title: 'Always Check DEMO MODE First',
    body: 'Look at the top-right pill before clicking anything. DEMO MODE means pretend practice money ($0.00 real cash at risk). Real money stays locked behind a 3-step safety gate and typed arming phrase.',
  }),
  Object.freeze({
    num: '02',
    title: 'Keep Your 43-Character Owner Key Private',
    body: 'Treat your Owner Key like the front-door key to your house. To watch from your phone or tablet safely, click Pair Phone / Tablet (QR) so all control buttons remain safely locked on your phone.',
  }),
  Object.freeze({
    num: '03',
    title: 'Cockpit Profit Numbers Are an Internal Ledger',
    body: 'Bank Vault and realized totals track performance inside CAS FOREX. Money only counts as confirmed cash in your bank once your broker actually completes a bank payout.',
  }),
  Object.freeze({
    num: '04',
    title: 'Markets Rest on Weekends and Major Holidays',
    body: 'Currency and index markets pause from Friday 2:00 PM PST until Sunday 2:00 PM PST. Quiet screens on weekends or US holidays mean the Holiday & Dead-Tape Shield is protecting you from choppy traps.',
  }),
  Object.freeze({
    num: '05',
    title: 'The 161-Point Safety Gate Never Sleeps',
    body: 'Every trade must pass the 161-parameter safety valve (0.55 minimum score), 1,000% margin protection, and 50-millisecond stop-loss checks (20 checks per second) — no button can disable those walls.',
  }),
]);

export const LEARN_EPISODES = Object.freeze([
  Object.freeze({
    id: 'ep1',
    num: '01',
    title: 'Opening the App, Top Bar & Pairing Your Phone',
    duration: '4–5 min',
    routeTarget: 'operate',
    routeLabel: 'Open 01 Operate',
    goal: 'Unlock the cockpit safely, understand every top-bar badge, and pair a phone/tablet in safe "Look Only" mode.',
    mouseSteps: Object.freeze([
      'Sweep the mouse across the top bar and point at the DEMO MODE pill on the top right.',
      'Hover over the Unlock Bar input box, Show/Hide button, and Unlock Live Cockpit button.',
      'Point at the green Owner Full Control badge and the 4 left-sidebar rooms (01 Operate, 02 Review, 03 Setup, 04 Learn).',
      'Click Pair Phone / Tablet (QR) to show the 120-second single-use QR code, Copy link, and Revoke buttons, then click Hide QR.',
      'Click Toggle theme once to preview Light vs. Dark mode.',
    ]),
    voiceover: 'Welcome to CAS FOREX! Think of this dashboard like the cockpit of a smart self-driving car for financial markets. Before touching any button, check the top-right badge: DEMO MODE means pretend practice money with zero real cash at risk. When you unlock with your 43-character Owner Key, the green Owner Full Control badge lights up. Want to check trades from your phone without accidental clicks? Click Pair Phone / Tablet (QR) for a one-time 120-second viewing pass where controls stay safely locked.',
  }),
  Object.freeze({
    id: 'ep2',
    num: '02',
    title: 'Reading the Big 4-Card Scoreboard Banner',
    duration: '4 min',
    routeTarget: 'operate',
    routeLabel: 'See Scoreboard on Operate',
    goal: 'Understand your Starting Balance, Surplus vs. Recovery Mode, 50% Profit Vault, and 8-hour global trading sessions in 5 seconds.',
    mouseSteps: Object.freeze([
      'Point at Card 1 (Net Surplus vs. Starting Capital) and read your online starting balance ($200,000.00).',
      'Notice the offline broker guard: if a broker disconnects, its balance is excluded so it never looks like a trading loss.',
      'Point at Card 2 (Current Session Realized P/L & Profit Ratchet) to check today\'s wins and losses.',
      'Point at Card 3 (50% Principal High-Water Vault) and highlight the Internal Ledger disclaimer.',
      'Point at Card 4 (Session Mode: Asia, London, New York 8-hour windows).',
    ]),
    voiceover: 'Just like the scoreboard at the top of a basketball game, these four cards tell the whole story in five seconds. Card 1 compares your current online equity against your starting balance. If you dip below starting money, Recovery Mode pauses vault sweeps so 100% of wins go straight toward rebuilding your base first. Card 2 tracks today\'s 8-hour session wins and losses, Card 3 tracks profits set aside once you are in surplus, and Card 4 tells you whether Asia, London, or New York is awake right now.',
  }),
  Object.freeze({
    id: 'ep3',
    num: '03',
    title: 'Choosing Your AI Brain & Thinking Speed',
    duration: '3 min',
    routeTarget: 'operate',
    routeLabel: 'See AI Switcher on Operate',
    goal: 'Pick between the 9 ranked AI models and 4 thinking speeds while knowing 50ms stop-loss protection never slows down.',
    mouseSteps: Object.freeze([
      'Hover over the Active AI Brain bar showing Claude Fable 5.2 (#1 default) through Qwen 3 0.6B (#9 offline backup).',
      'Glide across the 4 Thinking Depth pills: Auto (2-Speed), Fast (Low), Balanced (Medium), Deep (High).',
      'Leave Auto (2-Speed) selected for everyday use.',
    ]),
    voiceover: 'Here you pick which AI brain drives the car and how deeply it thinks before entering a trade. Nine ranked models sit ready — from Claude Fable 5.2 at number one down to Qwen 3 0.6B as your offline backup if the internet ever blinks. Leave Thinking Depth on Auto (2-Speed) so it reacts quickly on clean moves and thinks deeper on tricky setups. Best of all, your 50-millisecond stop-loss guard runs on a separate fast track, so protection never pauses while the AI thinks.',
  }),
  Object.freeze({
    id: 'ep4',
    num: '04',
    title: 'Practice High-Growth vs. Master Risk Dial (Cruise-Control Rule)',
    duration: '6 min',
    routeTarget: 'operate',
    routeLabel: 'Try Risk Dial on Operate',
    goal: 'Master the difference between the white Base knob (your cruise-control speed) and the glowing Live AI Pointer (real-time speed used right now).',
    mouseSteps: Object.freeze([
      'Circle the DEMO High-Growth Practice Mode panel ($0.00 real money, 5% practice cap, Disable button restores 1%/10%).',
      'Scroll to the Master Trading Aggression Dial (0.20% to 1.00% rainbow bar).',
      'Point at the white knob + BASE pin sitting on 0.60% Balanced, then trace the glowing AI LIVE diamond marker gliding along the rainbow bar to 0.95% High Risk.',
      'Click Chop, Trend, Strong Trend, and After Loss to watch the glowing AI LIVE pointer glide up and down in real time!',
      'Explain how flipping AI Discretion OFF locks the live pointer straight onto your white Base knob.',
    ]),
    voiceover: 'Think of the rainbow Master Dial like smart cruise control in a car. The white slider knob and BASE pin — say 0.60% Balanced — are the cruise-control speed YOU picked so you never forget your baseline. When AI Discretion is ON, your smart co-pilot speeds up on a clear Strong Trend (gliding the glowing AI LIVE diamond right up to 0.95% and lighting the AI LIVE tag on High Risk) or slows down in Chop or After Loss to protect you — without ever erasing your saved 0.60% knob. Flip AI Discretion OFF anytime and the live pointer locks straight onto your white knob.',
  }),
  Object.freeze({
    id: 'ep5',
    num: '05',
    title: 'Compounding, House Money (2x Rule) & News Shock Shield',
    duration: '4 min',
    routeTarget: 'operate',
    routeLabel: 'See Compounding on Operate',
    goal: 'Choose between 100% Full Compound (snowball) vs. 50%/50% Split (save half, grow half) and track the 2x House Money milestone.',
    mouseSteps: Object.freeze([
      'Hover over 100% Full Compound vs. 50% / 50% Balanced Split mode cards.',
      'Trace the 2x House Money progress bar showing how close you are to doubling starting capital.',
      'Point at the News Shock Shield status showing whether major economic news is pausing new entries.',
    ]),
    voiceover: 'Once your account grows above starting capital, choose how profits work for you. 100% Full Compound rolls every winning dollar back into growth like a snowball. 50% / 50% Balanced Split grows half and reserves half in your Bank Vault ledger. And watch the 2x House Money bar — once you double your original money, you can pull your seed capital out and play strictly on profits.',
  }),
  Object.freeze({
    id: 'ep6',
    num: '06',
    title: 'Account Snapshot, Brakes & Real-Money 3-Step Safety Gate',
    duration: '5 min',
    routeTarget: 'operate',
    routeLabel: 'See Account Snapshot on Operate',
    goal: 'Tell Equity apart from Balance instantly, read Open vs. Realized P/L, and understand the 80% / 12% / 8% real-money vault calculator.',
    mouseSteps: Object.freeze([
      'Point at Section 01 (Permissions & control) and click About Pause / About Stop to show the safety reminders.',
      'Sweep across Section 02 (Equity, Balance, Open P/L, Realized P/L).',
      'Scroll to the 80% / 12% / 8% Real-Money Deposit Calculator, 5-Gate Cloud Checklist, and locked Two-Key Arming Switch.',
    ]),
    voiceover: 'Here is the easiest way to remember Balance versus Equity: Balance is the cash already settled in your wallet. Open P/L is the floating gain or loss on trades still open right now. Equity is what you would have if every open trade closed this exact second. And below that sits the 3-step Real-Money Gate — keeping 80% of real money in a regulated safe harbor, 12% in primary trading, and 8% in backup failover, locked behind 5 cloud checks so nobody can switch to real money by accident.',
  }),
  Object.freeze({
    id: 'ep7',
    num: '07',
    title: 'AI Overseer Brakes, Safety Gate HUD & 20-Market Radar',
    duration: '5 min',
    routeTarget: 'operate',
    routeLabel: 'See Overseer & Radar on Operate',
    goal: 'Know exactly when to click Pause AI new risk vs. Stop AI trader vs. Emergency close all, read the 0.55 Safety Gate, and filter all 20 markets.',
    mouseSteps: Object.freeze([
      'Hover over Pause AI new risk, Resume AI loop, Stop AI trader, and Emergency close all (explain each calmly without triggering emergency close).',
      'Circle the Tactical HUD 161-Parameter Safety Gate and its 0.55 pass line.',
      'Click Indices, Forex, Held, and All tabs on the 20-Market Radar table to inspect live spreads.',
    ]),
    voiceover: 'You are always in charge of the brakes. Pause AI new risk stops new trades while keeping 50-millisecond stop-loss protection running on open trades. Stop AI trader halts the loop while broker stops stay active. Emergency close all is the fire alarm that closes everything and locks the AI until you click Re-arm & unlock. Right below, the Tactical HUD shows our 161-parameter Safety Gate (0.55 minimum score), and the 20-Market Radar lets you filter Indices, Forex, or Held positions in one click.',
  }),
  Object.freeze({
    id: 'ep8',
    num: '08',
    title: 'Live Candlestick Charts, 5-Tier Race & Micro Futures Proof',
    duration: '6 min',
    routeTarget: 'operate',
    routeLabel: 'See Charts & Tiers on Operate',
    goal: 'Read green/red candles and ENTRY/STOP/TP lines in 10 seconds, compare 5 starting account sizes side by side, and inspect Option B $5,000 Micro Futures.',
    mouseSteps: Object.freeze([
      'In Section 03, click M5 timeframe, toggle Single vs. Quad (4-chart grid), and click + / - zoom buttons.',
      'Trace Equity vs. Bank Vault Analytics and the 20-Market Thermal Heatmap.',
      'Scroll to the 5-Tier Parallel Account Growth Race ($300, $1,000, $3,000, $6,000, $300,000) and point at Auto-Replenish <= 70%.',
      'Scroll to Option B ($5,000.00 Micro Futures Proof: MNQ, MYM, MES, MGC) and its Replenish DEMO button.',
    ]),
    voiceover: 'Never read a candlestick chart? Green means price finished higher during that 5-minute bar, red means lower, and thin wicks show the highest and lowest reach. Horizontal lines mark your ENTRY, STOP safety net, and TAKE_PROFIT goal. Below the chart, the 5-Tier Parallel Race tests $300, $1,000, $3,000, $6,000, and $300,000 accounts on the exact same live market ticks for zero extra API cost, followed by Option B testing a $5,000 US Micro Futures account side by side.',
  }),
  Object.freeze({
    id: 'ep9',
    num: '09',
    title: 'Self-Learning Strategy Lab, Two-Way Notes & Money Flow Sandbox',
    duration: '6 min',
    routeTarget: 'operate',
    routeLabel: 'See Strategy Lab on Operate',
    goal: 'Watch the AI keep winners, retire failing setups, test new ideas in the Shadow Incubator, pin your own coaching notes, and simulate wins/losses safely.',
    mouseSteps: Object.freeze([
      'Circle the 4 Strategy Lab zones: Active Winning Lineup (S1–S4), Shadow Practice Incubator (S5), Quarantined Archive, and Field Notes.',
      'Point at Retire to Shadow on an active card and Re-Test in Shadow on a retired card.',
      'Type a sample headline and plain-English note in Leave a Note / Directive for the AI and highlight Pin Note to AI Memory.',
      'Scroll to Money Movement Flowchart & Lot Scenarios and click +1 Win, +1 Loss, +5 Wins, and Reset.',
    ]),
    voiceover: 'Think of the AI Strategy Lab like a championship sports team. Active Winning Lineup holds your starting roster on the field. Shadow Practice Incubator is the scrimmage field where brand-new AI ideas must prove themselves over 30 live-tick paper trades with real spreads and fees before touching account money. Quarantined Archive is the bench where losing chop strategies are automatically pulled to protect your balance. Best of all, you can leave pinned coaching notes right here that the AI reads before its next trade — and practice win/loss math safely in the Money Flow simulator right underneath!',
  }),
  Object.freeze({
    id: 'ep10',
    num: '10',
    title: 'Positions, 02 Review Evidence Room, 03 Setup & Voice Explainer',
    duration: '5 min',
    routeTarget: 'review',
    routeLabel: 'Open 02 Review',
    goal: 'Verify every decision receipt in 02 Review, adjust workspace themes in 03 Setup, and ask questions out loud with the floating Explainer helper.',
    mouseSteps: Object.freeze([
      'Click 02 Review in the left sidebar and toggle List vs. Atlas view; click a card to view the 4-stage proof chain (Proposal -> Authorization -> Receipt -> Observation).',
      'Click 03 Setup in the left sidebar to show Theme radios (System / Light / Dark) and read-only snapshot inspection.',
      'Open the floating Explainer helper tab, click What am I looking at?, and point out Talk (Mic) and Auto-Speak: ON.',
    ]),
    voiceover: 'Nothing in CAS FOREX is a black box. Click 02 Review anytime to audit the exact 4-step receipt chain behind every decision — from AI proposal to broker receipt. Click 03 Setup for light/dark appearance and offline snapshot checks. And whenever you are exploring on your own and forget what a button does, open the floating Explainer panel and click What am I looking at? or tap Talk (Mic) to ask out loud!',
  }),
]);

export const DAILY_CHECKLIST_ITEMS = Object.freeze([
  Object.freeze({ id: 'd1', text: 'Check top-right badge: confirm DEMO MODE (or intentional LIVE mode) and Connected · Live 24/7 Cloud.' }),
  Object.freeze({ id: 'd2', text: 'Glance at the 4 Scoreboard Cards: check Starting Balance surplus/recovery and today\'s 8-hour session P/L.' }),
  Object.freeze({ id: 'd3', text: 'Click Held on the 20-Market Radar: verify every open trade shows both a STOP safety net and a TAKE_PROFIT target.' }),
  Object.freeze({ id: 'd4', text: 'Read the newest 2–3 entries in AI Strategy Lab -> Live AI & Owner Field Notes.' }),
  Object.freeze({ id: 'd5', text: 'Resist micromanaging 5-second candles — let the 50ms stop protection and Two-Step Profit Ratchet work.' }),
]);

export const WEEKLY_CHECKLIST_ITEMS = Object.freeze([
  Object.freeze({ id: 'w1', text: 'Before Sunday 2:00 PM PST open, review each strategy\'s Starting Balance and Vaulted Profit contribution.' }),
  Object.freeze({ id: 'w2', text: 'Check Shadow Practice Incubator graduation bars (0/30 -> 30/30) for upcoming AI challengers.' }),
  Object.freeze({ id: 'w3', text: 'Pin 1 calm weekly coaching note for the AI if a major holiday or news week is ahead.' }),
  Object.freeze({ id: 'w4', text: 'Confirm your practice risk cap (DEMO High-Growth or Master Dial Base + AI Discretion switch) matches your comfort.' }),
]);

export const EMERGENCY_PLAYBOOK_ROWS = Object.freeze([
  Object.freeze({
    situation: 'Breaking news hit — stop NEW trades, keep guarding current open trades',
    button: 'Pause AI new risk',
    effect: 'Blocks new entries immediately while 50ms stop-loss protection keeps watching open trades.',
  }),
  Object.freeze({
    situation: 'One specific strategy looks choppy today — keep the other 3 running',
    button: 'Retire to Shadow (in AI Strategy Lab)',
    effect: 'Moves only that one strategy back to zero-risk paper testing.',
  }),
  Object.freeze({
    situation: 'Halt the AI decision loop while keeping existing broker SL/TP orders active',
    button: 'Stop AI trader',
    effect: 'Stops new AI cycles; open positions retain their broker stop-loss and take-profit orders.',
  }),
  Object.freeze({
    situation: 'Fire alarm — exit ALL open trades right now and lock trading',
    button: 'Emergency close all',
    effect: 'Submits immediate close orders for all open positions and locks new trades until you click Re-arm & unlock.',
  }),
]);

export const TROUBLESHOOTING_FAQ = Object.freeze([
  Object.freeze({
    q: 'Why is the white knob at 0.60% Balanced while the top badge says 0.95% High Risk?',
    a: 'AI Discretion is ON (smart cruise control). Your white knob stays on your saved 0.60% Base while the glowing AI LIVE diamond glides along the rainbow bar to 0.95% during a Strong Trend (or drops lower in Chop). Flip AI Discretion OFF to lock the live pointer straight onto 0.60%.',
  }),
  Object.freeze({
    q: 'Why did the AI take 0 trades for several hours?',
    a: 'Either markets are closed for the weekend (Fri 2 PM – Sun 2 PM PST), the US Holiday or 09:25–09:45 AM ET Opening-Bell Whipsaw Shield is active, spreads are too wide, or the 161-point Safety Gate scored below 0.55. Sitting safely in cash avoids chop losses!',
  }),
  Object.freeze({
    q: 'Why does Hugo\'s Way say Offline — did I lose that money?',
    a: 'No! Whenever a broker goes offline, CAS FOREX automatically excludes its disconnected balance from your starting capital baseline ($200,000.00 online total) and posts a clear notice so a broker outage is never counted as a trading loss.',
  }),
  Object.freeze({
    q: 'Why are control buttons disabled on my phone or tablet?',
    a: 'QR pairing intentionally opens a safe Read + Explainer session (Owner Controls Locked) so you can watch charts and ask questions anywhere without risking accidental taps.',
  }),
  Object.freeze({
    q: 'Why did a winning trade close early at a small green profit (+0.15R)?',
    a: 'The Two-Step Profit Ratchet protected you! Once a trade moves +0.60R in your favor it cuts stop risk by 60%, and at +0.90R/+1.00R it locks breakeven (+0.15R) so a strong winner never reverses into a full loss.',
  }),
]);

export const GLOSSARY_TERMS = Object.freeze([
  Object.freeze({ term: 'Forex', cat: 'basics', def: 'Buying one country\'s currency while selling another (for example, EURUSD compares the Euro against the US Dollar).' }),
  Object.freeze({ term: 'Index (SPX500, NAS100, US30)', cat: 'basics', def: 'A single price tracking a basket of major US companies (S&P 500, Nasdaq 100, or Dow 30).' }),
  Object.freeze({ term: 'Buy (Long) vs. Sell (Short)', cat: 'basics', def: 'Buy profits when price goes UP. Sell profits when price goes DOWN.' }),
  Object.freeze({ term: 'Spread', cat: 'basics', def: 'The small gap between the Buy price (Ask) and Sell price (Bid) — like the tiny fee at an airport currency booth.' }),
  Object.freeze({ term: 'Lot / Contract', cat: 'basics', def: 'Trade size. CAS FOREX calculates exact lot size automatically from your chosen risk % and stop-loss distance.' }),
  Object.freeze({ term: 'Balance vs. Equity', cat: 'profits', def: 'Balance is settled cash before open trades. Equity is your exact worth right now if every open trade closed immediately.' }),
  Object.freeze({ term: 'R-Multiple (+2R, -1R)', cat: 'profits', def: '1R equals the exact dollar amount risked on a trade. Risking $100 and making $220 is a +2.2R win.' }),
  Object.freeze({ term: 'Compounding & 2x House Money', cat: 'profits', def: 'Reinvesting wins to grow faster (100% Compound) or saving half (50/50 Split). At 2x starting capital, you can pull your original money out and trade purely on profits.' }),
  Object.freeze({ term: 'Stop-Loss (SL) & Take-Profit (TP)', cat: 'safety', def: 'Stop-Loss is your automatic safety net cutting a loss; Take-Profit is your automatic cash-out target.' }),
  Object.freeze({ term: 'Breakeven & Trailing Stop', cat: 'safety', def: 'Moving your safety net to entry (+0.15R) for a risk-free ride, then sliding it upward behind a winning move.' }),
  Object.freeze({ term: '161-Parameter Safety Valve (0.55)', cat: 'safety', def: 'The independent math gatekeeper (tks_meta_valve_controller) that inspects 161 safety checks and blocks any order scoring under 0.55.' }),
  Object.freeze({ term: 'Drawdown', cat: 'safety', def: 'How far an account has dipped below its highest balance peak.' }),
  Object.freeze({ term: 'Shadow Incubator', cat: 'lab', def: 'Zero-risk live-tick paper scrimmage where new AI strategies must prove positive results over 30 realistic trades before touching account money.' }),
  Object.freeze({ term: 'Quarantine', cat: 'lab', def: 'Automatically benching a losing strategy (for example after 4 chop losses) so it stops draining your starting balance.' }),
  Object.freeze({ term: 'Two-Way Field Notebook', cat: 'lab', def: 'Permanent tamper-proof log where the AI writes post-trade lessons and you pin coaching notes the AI reads before trading.' }),
]);

const DEMO_MODE_MAP = Object.freeze({
  CHOP: Object.freeze({ bps: 35, pct: '0.35%', label: 'Steady', posCls: 'dial-pos-35', lvlCls: 'dial-lvl-4', note: 'AI slowed DOWN for Chop -> 0.35% (protects your balance in bumpy sideways markets)' }),
  TREND: Object.freeze({ bps: 60, pct: '0.60%', label: 'Balanced', posCls: 'dial-pos-60', lvlCls: 'dial-lvl-6', note: 'Normal Trend -> stays right at your 0.60% Balanced base speed' }),
  STRONG_TREND: Object.freeze({ bps: 95, pct: '0.95%', label: 'High Risk', posCls: 'dial-pos-95', lvlCls: 'dial-lvl-10', note: 'AI boosted UP for Strong Trend -> 0.95% (glowing diamond glides to 0.95% while white base knob stays at 0.60%!)' }),
  AFTER_LOSS: Object.freeze({ bps: 30, pct: '0.30%', label: 'Safe', posCls: 'dial-pos-30', lvlCls: 'dial-lvl-3', note: 'AI slowed DOWN After Loss -> 0.30% (cools off automatically to protect your capital)' }),
});

export function createDefaultLearnState() {
  return {
    activeEpisodeId: 'ep1',
    showFullScript: true,
    glossaryCategory: 'all',
    checkedItems: {},
    demoMarketMode: 'STRONG_TREND',
    demoAiDiscretion: true,
    speakingEpisodeId: null,
  };
}

export function renderLearnGuidePage(state = {}) {
  const learn = state.learnGuide ?? createDefaultLearnState();
  const activeEp = LEARN_EPISODES.find((ep) => ep.id === learn.activeEpisodeId) ?? LEARN_EPISODES[0];
  const checked = learn.checkedItems ?? {};
  const gCat = ['all', 'basics', 'safety', 'profits', 'lab'].includes(learn.glossaryCategory) ? learn.glossaryCategory : 'all';
  const filteredGlossary = gCat === 'all' ? GLOSSARY_TERMS : GLOSSARY_TERMS.filter((t) => t.cat === gCat);

  const demoOn = learn.demoAiDiscretion !== false;
  const demoModeKey = DEMO_MODE_MAP[learn.demoMarketMode] ? learn.demoMarketMode : 'STRONG_TREND';
  const demoLive = demoOn
    ? DEMO_MODE_MAP[demoModeKey]
    : Object.freeze({
        bps: 60,
        pct: '0.60%',
        label: 'Balanced (Locked)',
        posCls: 'dial-pos-60',
        lvlCls: 'dial-lvl-6',
        note: 'AI Discretion is OFF -> Live pointer locks directly onto your white 0.60% Base knob (zero automatic scaling).',
      });

  const rulesHtml = GOLDEN_SAFETY_RULES.map((r) => `
    <article class="learn-rule-card">
      <span class="learn-rule-num">${escapeLearnHtml(r.num)}</span>
      <h3>${escapeLearnHtml(r.title)}</h3>
      <p>${escapeLearnHtml(r.body)}</p>
    </article>`).join('');

  const epTabsHtml = LEARN_EPISODES.map((ep) => {
    const isAct = ep.id === activeEp.id;
    return `<button type="button" class="learn-ep-tab${isAct ? ' is-active' : ''}" data-learn-ep="${escapeLearnHtml(ep.id)}" aria-pressed="${isAct ? 'true' : 'false'}">
      <span class="learn-ep-num">Ep. ${escapeLearnHtml(ep.num)}</span>
      <span class="learn-ep-short">${escapeLearnHtml(ep.title)}</span>
    </button>`;
  }).join('');

  const mouseStepsHtml = activeEp.mouseSteps.map((step, idx) => `
    <li><span class="learn-step-badge">Step ${idx + 1}</span><span>${escapeLearnHtml(step)}</span></li>`).join('');

  const dailyHtml = DAILY_CHECKLIST_ITEMS.map((item) => {
    const isDone = Boolean(checked[item.id]);
    return `<button type="button" class="learn-check-row${isDone ? ' is-checked' : ''}" data-learn-check="${escapeLearnHtml(item.id)}" aria-pressed="${isDone ? 'true' : 'false'}">
      <span class="learn-check-box" aria-hidden="true">${isDone ? '✓' : ''}</span>
      <span>${escapeLearnHtml(item.text)}</span>
    </button>`;
  }).join('');

  const weeklyHtml = WEEKLY_CHECKLIST_ITEMS.map((item) => {
    const isDone = Boolean(checked[item.id]);
    return `<button type="button" class="learn-check-row${isDone ? ' is-checked' : ''}" data-learn-check="${escapeLearnHtml(item.id)}" aria-pressed="${isDone ? 'true' : 'false'}">
      <span class="learn-check-box" aria-hidden="true">${isDone ? '✓' : ''}</span>
      <span>${escapeLearnHtml(item.text)}</span>
    </button>`;
  }).join('');

  const emergencyHtml = EMERGENCY_PLAYBOOK_ROWS.map((row) => `
    <tr>
      <td>${escapeLearnHtml(row.situation)}</td>
      <td><strong>${escapeLearnHtml(row.button)}</strong></td>
      <td>${escapeLearnHtml(row.effect)}</td>
    </tr>`).join('');

  const faqHtml = TROUBLESHOOTING_FAQ.map((f) => `
    <article class="learn-faq-card">
      <h3>${escapeLearnHtml(f.q)}</h3>
      <p>${escapeLearnHtml(f.a)}</p>
    </article>`).join('');

  const glossaryTabsHtml = [
    ['all', 'All Terms'],
    ['basics', 'Basics'],
    ['safety', 'Safety & Brakes'],
    ['profits', 'Profits & Vault'],
    ['lab', 'AI Strategy Lab'],
  ].map(([k, lbl]) => `<button type="button" class="button button-small${gCat === k ? ' button-primary' : ' button-secondary'}" data-learn-glossary="${escapeLearnHtml(k)}" aria-pressed="${gCat === k ? 'true' : 'false'}">${escapeLearnHtml(lbl)}</button>`).join('');

  const glossaryHtml = filteredGlossary.map((g) => `
    <article class="learn-glossary-card">
      <h4>${escapeLearnHtml(g.term)}</h4>
      <p>${escapeLearnHtml(g.def)}</p>
    </article>`).join('');

  const speakingThis = learn.speakingEpisodeId === activeEp.id;

  return `<section class="learn-page" data-learn-guide="true" data-learn-schema="${LEARN_GUIDE_SCHEMA}" aria-label="CAS Forex Beginner How-To and Learn Hub">
    <section class="panel learn-hero">
      <div class="learn-hero-top">
        <div>
          <p class="eyebrow">PLAIN-ENGLISH BEGINNER ACADEMY · READ-ONLY LEARNING ROOM</p>
          <h2>Welcome to CAS FOREX — Learn Every Button in 10 Simple Steps</h2>
          <p class="learn-lead">Never traded before? You are in the right place! Think of CAS FOREX like a <strong>smart self-driving car</strong> for 20 financial markets: the AI watches the road, a 161-point seatbelt checks every trade, and <strong>you</strong> hold the steering wheel, cruise control, and emergency brake at all times.</p>
        </div>
        <div class="learn-hero-actions">
          <button type="button" class="button button-primary" data-learn-print="true">Print / Save Handbook PDF</button>
          <button type="button" class="button button-secondary" data-route="operate">Jump to 01 Operate</button>
        </div>
      </div>
      <div class="learn-rules-grid" role="list" aria-label="Five Golden Safety Rules">${rulesHtml}</div>
    </section>

    <section class="panel learn-cruise-demo" data-learn-cruise-demo="true" aria-label="Interactive Cruise-Control Risk Dial Demo">
      <div class="learn-section-head">
        <div>
          <p class="eyebrow">TRY IT RISK-FREE · SOLVING THE #1 BEGINNER QUESTION</p>
          <h3>How the Rainbow Risk Dial Works (Smart Cruise-Control Demo)</h3>
          <p class="quiet-note">Click the road conditions below to watch the glowing <strong>AI LIVE</strong> pointer glide while your white <strong>BASE 0.60%</strong> knob stays anchored so you never lose your saved setting.</p>
        </div>
        <button type="button" class="button button-small ${demoOn ? 'button-primary' : 'button-secondary'}" data-learn-demo-ai="true" aria-pressed="${demoOn ? 'true' : 'false'}">${demoOn ? 'Demo AI Discretion: ON' : 'Demo AI Discretion: OFF (Locked)'}</button>
      </div>
      <div class="learn-demo-controls" role="group" aria-label="Demo road conditions">
        ${[
          ['CHOP', 'Chop (0.35%)'],
          ['TREND', 'Trend (0.60%)'],
          ['STRONG_TREND', 'Strong Trend (0.95%)'],
          ['AFTER_LOSS', 'After Loss (0.30%)'],
        ].map(([k, lbl]) => `<button type="button" class="button button-small${demoModeKey === k ? ' button-primary' : ' button-secondary'}" data-learn-demo-mode="${escapeLearnHtml(k)}" aria-pressed="${demoModeKey === k ? 'true' : 'false'}">${escapeLearnHtml(lbl)}</button>`).join('')}
      </div>
      <div class="learn-demo-bar-wrap">
        <div class="dial-live-rail" aria-hidden="true">
          <span class="dial-base-pin dial-pos-60">YOUR BASE 0.60%</span>
          <span class="dial-live-marker ${escapeLearnHtml(demoLive.posCls)} ${escapeLearnHtml(demoLive.lvlCls)}${demoOn && demoLive.bps !== 60 ? ' is-shifted' : ' is-locked'}" data-learn-demo-marker="true">
            <span class="dial-live-pill">${escapeLearnHtml(demoOn && demoLive.bps !== 60 ? `AI LIVE ${demoLive.pct}` : `LOCKED ${demoLive.pct}`)}</span>
            <span class="dial-live-diamond"></span>
          </span>
        </div>
        <div class="learn-demo-rainbow" aria-hidden="true"><span class="learn-demo-base-dot dial-pos-60"></span></div>
        <div class="learn-demo-scale" aria-hidden="true"><span>0.20% Safe</span><span>0.40% Steady</span><span>0.60% Balanced</span><span>0.80%</span><span>1.00% Max</span></div>
      </div>
      <p class="learn-demo-caption ${escapeLearnHtml(demoLive.lvlCls)}" data-learn-demo-caption="true">${escapeLearnHtml(demoLive.note)}</p>
    </section>

    <section class="panel learn-studio" data-learn-studio="true" aria-label="10-Episode Guided Video Walkthrough">
      <div class="learn-section-head">
        <div>
          <p class="eyebrow">10-EPISODE STEP-BY-STEP WALKTHROUGH &amp; VIDEO VOICEOVER SCRIPTS</p>
          <h3>Follow Along Screen by Screen (With Mouse Cues &amp; Spoken Teaching Scripts)</h3>
        </div>
      </div>
      <div class="learn-studio-grid">
        <div class="learn-ep-list" role="tablist" aria-label="10 learning episodes">${epTabsHtml}</div>
        <article class="learn-ep-detail" data-learn-active-ep="${escapeLearnHtml(activeEp.id)}">
          <div class="learn-ep-header">
            <div>
              <span class="learn-ep-kicker">EPISODE ${escapeLearnHtml(activeEp.num)} OF 10 · ${escapeLearnHtml(activeEp.duration)}</span>
              <h3>${escapeLearnHtml(activeEp.title)}</h3>
            </div>
            <div class="learn-ep-actions">
              <button type="button" class="button button-small button-primary" data-route="${escapeLearnHtml(activeEp.routeTarget)}">${escapeLearnHtml(activeEp.routeLabel)} →</button>
              <button type="button" class="button button-small button-secondary" data-learn-speak="${escapeLearnHtml(activeEp.id)}">${speakingThis ? 'Stop Reading' : 'Read Out Loud'}</button>
              <button type="button" class="button button-small button-secondary" data-learn-toggle-script="true">${learn.showFullScript ? 'Hide Script' : 'Show Voiceover Script'}</button>
            </div>
          </div>
          <p class="learn-ep-goal"><strong>What you will master:</strong> ${escapeLearnHtml(activeEp.goal)}</p>
          <div class="learn-mouse-box">
            <h4>Where to Move the Mouse (Step-by-Step)</h4>
            <ol class="learn-mouse-steps">${mouseStepsHtml}</ol>
          </div>
          ${learn.showFullScript ? `<div class="learn-voice-box" data-learn-script-box="true"><h4>Plain-English Voiceover Teaching Script</h4><p>${escapeLearnHtml(activeEp.voiceover)}</p></div>` : ''}
        </article>
      </div>
    </section>

    <section class="panel learn-routines" aria-label="Best Practices and Checklists">
      <p class="eyebrow">BEST PRACTICES PLAYBOOK · INTERACTIVE CHECKLISTS</p>
      <h3>Daily 3-Minute Check-In &amp; Weekly Sunday Routine</h3>
      <div class="learn-two-col">
        <div class="learn-checklist-col">
          <h4>Daily 3-Minute Check-In</h4>
          <div class="learn-checklist">${dailyHtml}</div>
        </div>
        <div class="learn-checklist-col">
          <h4>Weekly Sunday Routine (Before 2:00 PM PST Open)</h4>
          <div class="learn-checklist">${weeklyHtml}</div>
        </div>
      </div>
    </section>

    <section class="panel learn-emergency" aria-label="Emergency Button Playbook">
      <p class="eyebrow">WHICH BRAKE PEDAL SHOULD I PRESS?</p>
      <h3>Emergency Decision Table</h3>
      <div class="table-scroll">
        <table class="learn-table">
          <thead><tr><th>Situation</th><th>Exact Button to Click</th><th>What Happens Immediately</th></tr></thead>
          <tbody>${emergencyHtml}</tbody>
        </table>
      </div>
    </section>

    <section class="panel learn-faq" aria-label="Beginner Troubleshooting">
      <p class="eyebrow">COMMON BEGINNER QUESTIONS</p>
      <h3>"What If...?" Quick-Fix Answers</h3>
      <div class="learn-faq-grid">${faqHtml}</div>
    </section>

    <section class="panel learn-glossary" aria-label="Plain-English Glossary">
      <div class="learn-section-head">
        <div>
          <p class="eyebrow">ZERO-JARGON DICTIONARY</p>
          <h3>Plain-English Trading Glossary</h3>
        </div>
        <div class="learn-glossary-filters" role="group" aria-label="Glossary categories">${glossaryTabsHtml}</div>
      </div>
      <div class="learn-glossary-grid">${glossaryHtml}</div>
    </section>
  </section>`;
}
