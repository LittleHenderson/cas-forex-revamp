// Interactive 5-Tier Performance Calendar (Pacific Time, exact USD, market, BUY/SELL, session).
// Strict CSP compliant: zero inline styles, DOMParser node replacement only, 100% XSS-escaped.

const MONTH_NAMES = Object.freeze([
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
]);
const WEEKDAYS = Object.freeze(['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']);
const SESSION_KEYS = Object.freeze(['ASIA', 'LONDON', 'NEW_YORK']);
const SESSION_LABELS = Object.freeze({ ASIA: 'Asia', LONDON: 'London', NEW_YORK: 'New York' });
const SESSION_SHORT = Object.freeze({ ASIA: 'A', LONDON: 'L', NEW_YORK: 'NY' });

export const MAX_TIER_CALENDAR_BYTES = 524288;

export const STATIC_TIER_CALENDAR = Object.freeze({
  schema: 'cas-forex.tier-calendar/1',
  connected: false,
  timezone: 'America/Los_Angeles',
  selectedMonth: '',
  selectedTierId: 'ALL',
  availableMonths: [],
  tiers: [],
  monthSummary: {
    totalTrades: 0,
    wins: 0,
    losses: 0,
    breakeven: 0,
    winRatePct: '0.00',
    netPnlUsd: '0.00',
    grossWonUsd: '0.00',
    grossLostUsd: '0.00',
    bestDayDate: null,
    bestDayNetUsd: null,
    worstDayDate: null,
    worstDayNetUsd: null,
    bySession: {
      ASIA: { session: 'ASIA', label: 'Asia', trades: 0, wins: 0, losses: 0, breakeven: 0, netPnlUsd: '0.00' },
      LONDON: { session: 'LONDON', label: 'London', trades: 0, wins: 0, losses: 0, breakeven: 0, netPnlUsd: '0.00' },
      NEW_YORK: { session: 'NEW_YORK', label: 'New York', trades: 0, wins: 0, losses: 0, breakeven: 0, netPnlUsd: '0.00' },
    },
  },
  days: [],
});

export function createDefaultTierCalendarUiState() {
  return {
    selectedTierId: 'ALL',
    selectedMonth: '',
    selectedDate: '',
    selectedSession: 'ALL',
  };
}

function e(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function cleanDecStr(raw, fallback = '0.00') {
  const s = String(raw ?? '').trim();
  return /^-?\d+(?:\.\d+)?$/.test(s) ? s : fallback;
}

function parseCentsBigInt(raw) {
  const s = cleanDecStr(raw, '0.00');
  const neg = s.startsWith('-');
  const body = neg ? s.slice(1) : s;
  const [wholePart, fracPart = ''] = body.split('.');
  const frac2 = (fracPart + '00').slice(0, 2);
  const cents = BigInt(wholePart || '0') * 100n + BigInt(frac2 || '0');
  return neg ? -cents : cents;
}

function formatCentsUsd(cents, signed = true) {
  const neg = cents < 0n;
  const abs = neg ? -cents : cents;
  const whole = (abs / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const frac = (abs % 100n).toString().padStart(2, '0');
  if (neg) return `-$${whole}.${frac}`;
  if (signed && cents > 0n) return `+$${whole}.${frac}`;
  return `$${whole}.${frac}`;
}

export function formatExactSignedUsd(raw) {
  return formatCentsUsd(parseCentsBigInt(raw), true);
}

function formatExactUnsignedUsd(raw) {
  const c = parseCentsBigInt(raw);
  return formatCentsUsd(c < 0n ? -c : c, false);
}

function pnlSignClass(raw) {
  const c = parseCentsBigInt(raw);
  if (c > 0n) return 'tc-pos';
  if (c < 0n) return 'tc-neg';
  return 'tc-flat';
}

function monthLabel(ym) {
  if (!/^\d{4}-\d{2}$/.test(String(ym || ''))) return 'Standby Calendar';
  const [yStr, mStr] = ym.split('-');
  const idx = Number(mStr) - 1;
  return `${MONTH_NAMES[idx] ?? mStr} ${yStr}`;
}

function shortTierLabel(tier) {
  const lbl = String(tier?.label || tier?.tierId || '').trim();
  if (lbl.includes('300,000') || tier?.tierId === 'TIER_1_CURRENT') return '$300,000 Barbell';
  if (lbl.includes('6,000') || tier?.tierId === 'TIER_4_6000') return '$6,000 Accel';
  if (lbl.includes('3,000') || tier?.tierId === 'TIER_3_3000') return '$3,000 Growth';
  if (lbl.includes('1,000') || tier?.tierId === 'TIER_2_1000') return '$1,000 Starter';
  if (lbl.includes('300') || tier?.tierId === 'TIER_5_300') return '$300 Micro';
  return lbl || 'Tier';
}

function friendlyReason(raw) {
  const r = String(raw || '').trim().toUpperCase();
  if (r === 'TAKE_PROFIT') return 'Take Profit';
  if (r === 'STOP_LOSS') return 'Stop Loss';
  if (r === 'BREAKEVEN_STOP') return 'Break-Even';
  if (r === 'TRAILING_STOP') return 'Trailing Stop';
  return String(raw || 'Closed');
}

function normalizeSessionRow(raw, fallbackKey) {
  const key = SESSION_KEYS.includes(String(raw?.session || '').toUpperCase())
    ? String(raw.session).toUpperCase()
    : fallbackKey;
  return {
    session: key,
    label: String(raw?.label || SESSION_LABELS[key] || key),
    trades: Math.max(0, Number(raw?.trades || 0) || 0),
    wins: Math.max(0, Number(raw?.wins || 0) || 0),
    losses: Math.max(0, Number(raw?.losses || 0) || 0),
    breakeven: Math.max(0, Number(raw?.breakeven || 0) || 0),
    netPnlUsd: cleanDecStr(raw?.net_pnl_usd ?? raw?.netPnlUsd, '0.00'),
  };
}

export function normalizeTierCalendar(raw) {
  if (!raw || typeof raw !== 'object') return STATIC_TIER_CALENDAR;
  const connected = raw.connected !== undefined
    ? Boolean(raw.connected)
    : (raw.schema === 'cas-forex.tier-calendar/1' && Boolean(raw.selected_month || raw.selectedMonth));

  const rawSummary = raw.month_summary ?? raw.monthSummary ?? {};
  const rawBySess = rawSummary.by_session ?? rawSummary.bySession ?? {};
  const bySession = {};
  for (const sk of SESSION_KEYS) {
    bySession[sk] = normalizeSessionRow(rawBySess[sk], sk);
  }

  const tiers = Array.isArray(raw.tiers)
    ? raw.tiers.map((t) => ({
        tierId: String(t?.tier_id ?? t?.tierId ?? ''),
        label: String(t?.label ?? ''),
        startingCapitalUsd: cleanDecStr(t?.starting_capital_usd ?? t?.startingCapitalUsd, '0.00'),
        balanceUsd: cleanDecStr(t?.balance_usd ?? t?.balanceUsd, '0.00'),
        equityUsd: cleanDecStr(t?.equity_usd ?? t?.equityUsd, '0.00'),
        monthNetPnlUsd: cleanDecStr(t?.month_net_pnl_usd ?? t?.monthNetPnlUsd, '0.00'),
        monthGrossWonUsd: cleanDecStr(t?.month_gross_won_usd ?? t?.monthGrossWonUsd, '0.00'),
        monthGrossLostUsd: cleanDecStr(t?.month_gross_lost_usd ?? t?.monthGrossLostUsd, '0.00'),
        monthWins: Math.max(0, Number(t?.month_wins ?? t?.monthWins ?? 0) || 0),
        monthLosses: Math.max(0, Number(t?.month_losses ?? t?.monthLosses ?? 0) || 0),
        monthBreakeven: Math.max(0, Number(t?.month_breakeven ?? t?.monthBreakeven ?? 0) || 0),
        monthTrades: Math.max(0, Number(t?.month_trades ?? t?.monthTrades ?? 0) || 0),
      })).filter((t) => t.tierId)
    : [];

  const days = Array.isArray(raw.days)
    ? raw.days.map((d) => {
        const dSessRaw = d?.session_breakdown ?? d?.sessionBreakdown ?? {};
        const dSess = {};
        for (const sk of SESSION_KEYS) {
          dSess[sk] = normalizeSessionRow(dSessRaw[sk], sk);
        }
        const trades = Array.isArray(d?.trades)
          ? d.trades.map((tr) => ({
              tradeId: String(tr?.trade_id ?? tr?.tradeId ?? ''),
              tierId: String(tr?.tier_id ?? tr?.tierId ?? ''),
              tierLabel: String(tr?.tier_label ?? tr?.tierLabel ?? ''),
              symbol: String(tr?.symbol ?? '').toUpperCase(),
              side: String(tr?.side ?? '').toUpperCase(),
              session: SESSION_KEYS.includes(String(tr?.session ?? '').toUpperCase())
                ? String(tr.session).toUpperCase()
                : 'NEW_YORK',
              sessionLabel: String(tr?.session_label ?? tr?.sessionLabel ?? ''),
              datePacific: String(tr?.date_pacific ?? tr?.datePacific ?? ''),
              timePacific: String(tr?.time_pacific ?? tr?.timePacific ?? ''),
              closedAtPacific: String(tr?.closed_at_pacific ?? tr?.closedAtPacific ?? ''),
              closedAtUtc: String(tr?.closed_at_utc ?? tr?.closedAtUtc ?? ''),
              openedAtPacific: String(tr?.opened_at_pacific ?? tr?.openedAtPacific ?? ''),
              netPnlUsd: cleanDecStr(tr?.net_pnl_usd ?? tr?.netPnlUsd, '0.00'),
              commissionUsd: cleanDecStr(tr?.commission_usd ?? tr?.commissionUsd, '0.00'),
              entryPrice: String(tr?.entry_price ?? tr?.entryPrice ?? ''),
              exitPrice: String(tr?.exit_price ?? tr?.exitPrice ?? ''),
              closeReason: String(tr?.close_reason ?? tr?.closeReason ?? ''),
            }))
          : [];
        return {
          date: String(d?.date ?? ''),
          dayOfMonth: Math.max(1, Math.min(31, Number(d?.day_of_month ?? d?.dayOfMonth ?? 1) || 1)),
          weekdayLabel: String(d?.weekday_label ?? d?.weekdayLabel ?? ''),
          netPnlUsd: cleanDecStr(d?.net_pnl_usd ?? d?.netPnlUsd, '0.00'),
          grossWonUsd: cleanDecStr(d?.gross_won_usd ?? d?.grossWonUsd, '0.00'),
          grossLostUsd: cleanDecStr(d?.gross_lost_usd ?? d?.grossLostUsd, '0.00'),
          tradesCount: Math.max(0, Number(d?.trades_count ?? d?.tradesCount ?? trades.length) || 0),
          wins: Math.max(0, Number(d?.wins ?? 0) || 0),
          losses: Math.max(0, Number(d?.losses ?? 0) || 0),
          breakeven: Math.max(0, Number(d?.breakeven ?? 0) || 0),
          sessions: Array.isArray(d?.sessions) ? d.sessions.map((s) => String(s).toUpperCase()).filter((s) => SESSION_KEYS.includes(s)) : [],
          markets: Array.isArray(d?.markets) ? d.markets.map((m) => String(m).toUpperCase()) : [],
          sessionBreakdown: dSess,
          trades,
          tradesTruncated: Boolean(d?.trades_truncated ?? d?.tradesTruncated),
        };
      }).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d.date))
    : [];

  return {
    schema: 'cas-forex.tier-calendar/1',
    connected,
    timezone: String(raw.timezone || 'America/Los_Angeles'),
    selectedMonth: String(raw.selected_month ?? raw.selectedMonth ?? ''),
    selectedTierId: String(raw.selected_tier_id ?? raw.selectedTierId ?? 'ALL').toUpperCase(),
    availableMonths: Array.isArray(raw.available_months ?? raw.availableMonths)
      ? (raw.available_months ?? raw.availableMonths).map((m) => String(m)).filter((m) => /^\d{4}-\d{2}$/.test(m))
      : [],
    tiers,
    monthSummary: {
      totalTrades: Math.max(0, Number(rawSummary.total_trades ?? rawSummary.totalTrades ?? 0) || 0),
      wins: Math.max(0, Number(rawSummary.wins ?? 0) || 0),
      losses: Math.max(0, Number(rawSummary.losses ?? 0) || 0),
      breakeven: Math.max(0, Number(rawSummary.breakeven ?? 0) || 0),
      winRatePct: cleanDecStr(rawSummary.win_rate_pct ?? rawSummary.winRatePct, '0.00'),
      netPnlUsd: cleanDecStr(rawSummary.net_pnl_usd ?? rawSummary.netPnlUsd, '0.00'),
      grossWonUsd: cleanDecStr(rawSummary.gross_won_usd ?? rawSummary.grossWonUsd, '0.00'),
      grossLostUsd: cleanDecStr(rawSummary.gross_lost_usd ?? rawSummary.grossLostUsd, '0.00'),
      bestDayDate: rawSummary.best_day_date ?? rawSummary.bestDayDate ?? null,
      bestDayNetUsd: rawSummary.best_day_net_usd ?? rawSummary.bestDayNetUsd ?? null,
      worstDayDate: rawSummary.worst_day_date ?? rawSummary.worstDayDate ?? null,
      worstDayNetUsd: rawSummary.worst_day_net_usd ?? rawSummary.worstDayNetUsd ?? null,
      bySession,
    },
    days,
  };
}

export function resolveCockpitTierCalendar(state) {
  return normalizeTierCalendar(state?.tierCalendar ?? STATIC_TIER_CALENDAR);
}

function buildCalendarMonthGrid(ym) {
  if (!/^\d{4}-\d{2}$/.test(ym)) return [];
  const [yStr, mStr] = ym.split('-');
  const year = Number(yStr);
  const monthIdx = Number(mStr) - 1;
  const firstDow = new Date(Date.UTC(year, monthIdx, 1)).getUTCDay();
  const daysInMonth = new Date(Date.UTC(year, monthIdx + 1, 0)).getUTCDate();
  const cells = [];
  for (let i = 0; i < firstDow; i += 1) cells.push(null);
  for (let day = 1; day <= daysInMonth; day += 1) {
    const dStr = `${yStr}-${mStr}-${String(day).padStart(2, '0')}`;
    cells.push({ day, date: dStr });
  }
  while (cells.length % 7 !== 0) cells.push(null);
  return cells;
}

function filterDayForSession(dayObj, sessionFilter) {
  if (!dayObj) return null;
  if (sessionFilter === 'ALL' || !SESSION_KEYS.includes(sessionFilter)) {
    return {
      netCents: parseCentsBigInt(dayObj.netPnlUsd),
      wonCents: parseCentsBigInt(dayObj.grossWonUsd),
      lostCents: parseCentsBigInt(dayObj.grossLostUsd),
      tradesCount: dayObj.tradesCount,
      wins: dayObj.wins,
      losses: dayObj.losses,
      sessions: dayObj.sessions,
      trades: dayObj.trades,
    };
  }
  const trades = dayObj.trades.filter((tr) => tr.session === sessionFilter);
  const sb = dayObj.sessionBreakdown?.[sessionFilter];
  let wonCents = 0n;
  let lostCents = 0n;
  for (const tr of trades) {
    const c = parseCentsBigInt(tr.netPnlUsd);
    if (c > 0n) wonCents += c;
    else if (c < 0n) lostCents += c;
  }
  return {
    netCents: sb ? parseCentsBigInt(sb.netPnlUsd) : (wonCents + lostCents),
    wonCents,
    lostCents,
    tradesCount: sb ? sb.trades : trades.length,
    wins: sb ? sb.wins : trades.filter((t) => parseCentsBigInt(t.netPnlUsd) > 0n).length,
    losses: sb ? sb.losses : trades.filter((t) => parseCentsBigInt(t.netPnlUsd) < 0n).length,
    sessions: (sb ? sb.trades : trades.length) > 0 ? [sessionFilter] : [],
    trades,
  };
}

function renderTierCalendarZones(model, rawUiState = null) {
  const ui = {
    ...createDefaultTierCalendarUiState(),
    ...(rawUiState && typeof rawUiState === 'object' ? rawUiState : {}),
  };
  const sessionFilter = SESSION_KEYS.includes(String(ui.selectedSession || '').toUpperCase())
    ? String(ui.selectedSession).toUpperCase()
    : 'ALL';

  const dayByDate = new Map();
  for (const d of model.days) dayByDate.set(d.date, d);

  // Resolve selected date: keep user selection if inside current month, else newest day with trades
  let selectedDate = String(ui.selectedDate || '');
  if (!dayByDate.has(selectedDate)) {
    selectedDate = model.days.length > 0 ? model.days[model.days.length - 1].date : '';
  }

  // Tier tabs (All 5 Tiers + each individual tier with exact monthly dollar net)
  const totalAllNetCents = model.tiers.reduce((acc, t) => acc + parseCentsBigInt(t.monthNetPnlUsd), 0n);
  const allTabSelected = model.selectedTierId === 'ALL';
  const tierTabsHtml = `<div class="tc-tier-tabs" role="tablist" aria-label="Filter calendar by account tier">`
    + `<button type="button" role="tab" class="tc-tab ${allTabSelected ? 'tc-tab-active' : ''}" aria-selected="${allTabSelected ? 'true' : 'false'}" data-tc-tier="ALL">`
    + `<span class="tc-tab-name">All 5 Tiers</span>`
    + `<span class="tc-tab-net ${totalAllNetCents > 0n ? 'tc-pos' : totalAllNetCents < 0n ? 'tc-neg' : 'tc-flat'}">${e(formatCentsUsd(totalAllNetCents, true))}</span>`
    + `</button>`
    + model.tiers.map((t) => {
        const active = model.selectedTierId === t.tierId;
        return `<button type="button" role="tab" class="tc-tab ${active ? 'tc-tab-active' : ''}" aria-selected="${active ? 'true' : 'false'}" data-tc-tier="${e(t.tierId)}">`
          + `<span class="tc-tab-name">${e(shortTierLabel(t))}</span>`
          + `<span class="tc-tab-net ${pnlSignClass(t.monthNetPnlUsd)}">${e(formatExactSignedUsd(t.monthNetPnlUsd))}</span>`
          + `</button>`;
      }).join('')
    + `</div>`;

  // Month switcher + Session filter pills
  const months = model.availableMonths.length > 0 ? model.availableMonths : (model.selectedMonth ? [model.selectedMonth] : []);
  const mIdx = months.indexOf(model.selectedMonth);
  const prevMonth = mIdx >= 0 && mIdx + 1 < months.length ? months[mIdx + 1] : '';
  const nextMonth = mIdx > 0 ? months[mIdx - 1] : '';
  const controlsHtml = `<div class="tc-controls-bar">`
    + `<div class="tc-month-nav">`
    + `<button type="button" class="button button-small button-secondary" data-tc-month="${e(prevMonth)}"${prevMonth ? '' : ' disabled'}>&lsaquo; Prev Month</button>`
    + `<strong class="tc-month-title">${e(monthLabel(model.selectedMonth))}</strong>`
    + `<button type="button" class="button button-small button-secondary" data-tc-month="${e(nextMonth)}"${nextMonth ? '' : ' disabled'}>Next Month &rsaquo;</button>`
    + `</div>`
    + `<div class="tc-session-filters" role="group" aria-label="Filter calendar by trading session">`
    + [['ALL', 'All Sessions'], ['ASIA', 'Asia'], ['LONDON', 'London'], ['NEW_YORK', 'New York']].map(([code, lbl]) => {
        const active = sessionFilter === code;
        return `<button type="button" class="button button-small ${active ? 'selected' : 'button-secondary'}" data-tc-session="${e(code)}" aria-pressed="${active ? 'true' : 'false'}">${e(lbl)}</button>`;
      }).join('')
    + `</div>`
    + `</div>`;

  // Monthly summary strip (respecting active session filter!)
  const ms = model.monthSummary;
  const activeSessSummary = sessionFilter === 'ALL' ? null : ms.bySession?.[sessionFilter];
  const dispNetUsd = activeSessSummary ? activeSessSummary.netPnlUsd : ms.netPnlUsd;
  const dispWins = activeSessSummary ? activeSessSummary.wins : ms.wins;
  const dispLosses = activeSessSummary ? activeSessSummary.losses : ms.losses;
  const dispTotal = activeSessSummary ? activeSessSummary.trades : ms.totalTrades;
  const dispWr = dispTotal > 0 ? ((dispWins * 100) / dispTotal).toFixed(2) : '0.00';

  const summaryHtml = `<div class="tc-summary-grid">`
    + `<div class="tc-stat-card"><span class="tc-stat-label">Month Net (${e(sessionFilter === 'ALL' ? 'All Sessions' : SESSION_LABELS[sessionFilter])})</span><strong class="tc-stat-val ${pnlSignClass(dispNetUsd)}">${e(formatExactSignedUsd(dispNetUsd))}</strong><span class="tc-stat-sub">${e(String(dispWins))}W / ${e(String(dispLosses))}L (${e(dispWr)}%)</span></div>`
    + `<div class="tc-stat-card"><span class="tc-stat-label">Total Won</span><strong class="tc-stat-val tc-pos">${e(formatExactSignedUsd(ms.grossWonUsd))}</strong><span class="tc-stat-sub">Gross winning trades</span></div>`
    + `<div class="tc-stat-card"><span class="tc-stat-label">Total Lost</span><strong class="tc-stat-val tc-neg">${e(formatExactSignedUsd(ms.grossLostUsd))}</strong><span class="tc-stat-sub">Gross losing trades</span></div>`
    + SESSION_KEYS.map((sk) => {
        const sr = ms.bySession?.[sk] || { label: SESSION_LABELS[sk], trades: 0, wins: 0, losses: 0, netPnlUsd: '0.00' };
        return `<div class="tc-stat-card tc-stat-session"><span class="tc-stat-label">${e(sr.label)} Session</span><strong class="tc-stat-val ${pnlSignClass(sr.netPnlUsd)}">${e(formatExactSignedUsd(sr.netPnlUsd))}</strong><span class="tc-stat-sub">${e(String(sr.wins))}W / ${e(String(sr.losses))}L · ${e(String(sr.trades))} trades</span></div>`;
      }).join('')
    + `</div>`;

  // 7-column calendar grid
  const cells = buildCalendarMonthGrid(model.selectedMonth);
  const gridBodyHtml = cells.length === 0
    ? `<p class="quiet-note">Connect to live cockpit server to load tier trade calendar history.</p>`
    : `<div class="tc-weekdays">${WEEKDAYS.map((w) => `<div class="tc-weekday">${e(w)}</div>`).join('')}</div>`
      + `<div class="tc-grid">`
      + cells.map((cell) => {
          if (!cell) return `<div class="tc-cell tc-cell-empty" aria-hidden="true"></div>`;
          const rawDay = dayByDate.get(cell.date);
          const fDay = rawDay ? filterDayForSession(rawDay, sessionFilter) : null;
          const hasTrades = Boolean(fDay && fDay.tradesCount > 0);
          const isSel = cell.date === selectedDate;
          const tone = !hasTrades
            ? 'tc-cell-idle'
            : (fDay.netCents > 0n ? 'tc-cell-win' : fDay.netCents < 0n ? 'tc-cell-loss' : 'tc-cell-flat');
          const sessBadges = hasTrades
            ? `<span class="tc-cell-sessions">${fDay.sessions.map((s) => `<span class="tc-sess-chip">${e(SESSION_SHORT[s] || s)}</span>`).join('')}</span>`
            : '';
          if (!hasTrades) {
            return `<div class="tc-cell ${tone}"><span class="tc-cell-num">${e(String(cell.day))}</span><span class="tc-cell-none">&mdash;</span></div>`;
          }
          return `<button type="button" class="tc-cell ${tone} ${isSel ? 'tc-cell-selected' : ''}" data-tc-date="${e(cell.date)}" aria-pressed="${isSel ? 'true' : 'false'}">`
            + `<span class="tc-cell-top"><span class="tc-cell-num">${e(String(cell.day))}</span>${sessBadges}</span>`
            + `<strong class="tc-cell-pnl">${e(formatCentsUsd(fDay.netCents, true))}</strong>`
            + `<span class="tc-cell-wl">${e(String(fDay.wins))}W / ${e(String(fDay.losses))}L</span>`
            + `</button>`;
        }).join('')
      + `</div>`;

  // Selected day trade-by-trade drilldown table
  let detailHtml = '';
  const selDayObj = selectedDate ? dayByDate.get(selectedDate) : null;
  if (!selDayObj) {
    detailHtml = `<div class="tc-detail-box"><p class="quiet-note">No closed tier trades recorded for ${e(monthLabel(model.selectedMonth))} under the selected filter yet.</p></div>`;
  } else {
    const fSel = filterDayForSession(selDayObj, sessionFilter);
    const rowsHtml = fSel.trades.length === 0
      ? `<tr><td colspan="7" class="muted">No trades closed during ${e(SESSION_LABELS[sessionFilter] || sessionFilter)} session on ${e(selDayObj.date)}.</td></tr>`
      : fSel.trades.map((tr) => {
          const pnlCls = pnlSignClass(tr.netPnlUsd);
          const sideCls = tr.side === 'BUY' ? 'tc-side-buy' : 'tc-side-sell';
          return `<tr>`
            + `<td>${e(tr.timePacific)}</td>`
            + `<td>${e(shortTierLabel({ tierId: tr.tierId, label: tr.tierLabel }))}</td>`
            + `<td><strong>${e(tr.symbol)}</strong></td>`
            + `<td><span class="tc-side-pill ${sideCls}">${e(tr.side)}</span></td>`
            + `<td>${e(tr.sessionLabel || SESSION_LABELS[tr.session] || tr.session)}</td>`
            + `<td class="${pnlCls}"><strong>${e(formatExactSignedUsd(tr.netPnlUsd))}</strong></td>`
            + `<td>${e(friendlyReason(tr.closeReason))}</td>`
            + `</tr>`;
        }).join('');

    detailHtml = `<div class="tc-detail-box">`
      + `<div class="tc-detail-header">`
      + `<div><strong>${e(selDayObj.weekdayLabel)}, ${e(selDayObj.date)} (Pacific Time)</strong> · <span class="muted">${e(String(fSel.tradesCount))} closed trade(s) · ${e(String(fSel.wins))}W / ${e(String(fSel.losses))}L</span></div>`
      + `<div class="tc-detail-totals">`
      + `<span class="${fSel.netCents > 0n ? 'tc-pos' : fSel.netCents < 0n ? 'tc-neg' : 'tc-flat'}">Net: <strong>${e(formatCentsUsd(fSel.netCents, true))}</strong></span>`
      + `<span class="tc-pos">Won: ${e(formatCentsUsd(fSel.wonCents, true))}</span>`
      + `<span class="tc-neg">Lost: ${e(formatCentsUsd(fSel.lostCents, true))}</span>`
      + `</div>`
      + `</div>`
      + `<div class="tc-table-scroll"><table class="ai-ticket-table tc-trade-table" aria-label="Selected day tier trades">`
      + `<thead><tr><th>Time (PT)</th><th>Tier</th><th>Market</th><th>Side</th><th>Session</th><th>Won / Lost ($)</th><th>Exit</th></tr></thead>`
      + `<tbody>${rowsHtml}</tbody>`
      + `</table></div>`
      + `</div>`;
  }

  const badgeText = model.connected ? 'Live Tier Ledger · Pacific Time' : 'Standby Preview';
  return {
    badgeHtml: `<span class="state-rule" aria-hidden="true"></span>${e(badgeText)}`,
    tierTabsHtml,
    controlsHtml,
    summaryHtml,
    gridBodyHtml,
    detailHtml,
  };
}

export function renderTierCalendarPanel(rawModel, rawUiState = null) {
  const model = normalizeTierCalendar(rawModel);
  const z = renderTierCalendarZones(model, rawUiState);
  return `<section class="panel tier-calendar-panel" data-tier-calendar="true" aria-label="5-Tier Performance Calendar">`
    + `<div class="section-heading">`
    + `<div><p class="eyebrow">SECTION B.6 · PACIFIC TIME (PT) · WINS, LOSSES, MARKET &amp; SESSION</p><h2>Tier Performance Calendar</h2></div>`
    + `<span class="tag" data-tc-slot="badge">${z.badgeHtml}</span>`
    + `</div>`
    + `<p class="panel-copy">Track exact dollars won or lost on every date and time for each of the 5 tiers (or all 5 combined), broken down by market, BUY/SELL direction, and Asia, London, and New York sessions. Tap any date to inspect every trade.</p>`
    + `<div data-tc-slot="tier-tabs">${z.tierTabsHtml}</div>`
    + `<div data-tc-slot="controls">${z.controlsHtml}</div>`
    + `<div data-tc-slot="summary">${z.summaryHtml}</div>`
    + `<div data-tc-slot="grid">${z.gridBodyHtml}</div>`
    + `<div data-tc-slot="detail">${z.detailHtml}</div>`
    + `</section>`;
}

export function patchTierCalendarPanelInPlace(panelEl, rawModel, rawUiState = null) {
  if (!panelEl || typeof panelEl.querySelector !== 'function') return;
  const doc = panelEl.ownerDocument;
  if (!doc || typeof DOMParser === 'undefined') return;
  const model = normalizeTierCalendar(rawModel);
  const z = renderTierCalendarZones(model, rawUiState);
  const parser = new DOMParser();
  const slots = [
    ['badge', z.badgeHtml],
    ['tier-tabs', z.tierTabsHtml],
    ['controls', z.controlsHtml],
    ['summary', z.summaryHtml],
    ['grid', z.gridBodyHtml],
    ['detail', z.detailHtml],
  ];
  for (const [name, html] of slots) {
    const node = panelEl.querySelector(`[data-tc-slot="${name}"]`);
    if (!node) continue;
    const parsed = parser.parseFromString(`<body>${html}</body>`, 'text/html');
    node.replaceChildren(...Array.from(parsed.body.childNodes).map((n) => doc.importNode(n, true)));
  }
}

export const TIER_CALENDAR_CSS_SNIPPET = `
/* PR #59: Interactive 5-Tier Performance Calendar */
.tier-calendar-panel {
  margin-top: 1.25rem;
}
.tc-tier-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-bottom: 0.85rem;
}
.tc-tab {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 0.15rem;
  padding: 0.45rem 0.75rem;
  border-radius: 0.55rem;
  border: 1px solid rgba(148, 163, 184, 0.28);
  background: rgba(15, 23, 42, 0.65);
  color: inherit;
  cursor: pointer;
  font-size: 0.82rem;
}
.tc-tab-active {
  border-color: #38bdf8;
  background: rgba(56, 189, 248, 0.16);
  box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.45);
}
.tc-tab-name {
  font-weight: 600;
}
.tc-tab-net {
  font-size: 0.78rem;
  font-variant-numeric: tabular-nums;
}
.tc-controls-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.65rem;
  margin-bottom: 0.85rem;
}
.tc-month-nav,
.tc-session-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
}
.tc-month-title {
  min-width: 9rem;
  text-align: center;
  font-size: 0.98rem;
}
.tc-summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  gap: 0.55rem;
  margin-bottom: 0.95rem;
}
.tc-stat-card {
  display: flex;
  flex-direction: column;
  gap: 0.15rem;
  padding: 0.55rem 0.7rem;
  border-radius: 0.55rem;
  border: 1px solid rgba(148, 163, 184, 0.2);
  background: rgba(15, 23, 42, 0.55);
}
.tc-stat-label {
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  opacity: 0.78;
}
.tc-stat-val {
  font-size: 1.02rem;
  font-variant-numeric: tabular-nums;
}
.tc-stat-sub {
  font-size: 0.74rem;
  opacity: 0.8;
}
.tc-pos {
  color: #34d399;
}
.tc-neg {
  color: #f87171;
}
.tc-flat {
  color: #cbd5e1;
}
.tc-weekdays {
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  gap: 0.35rem;
  margin-bottom: 0.35rem;
}
.tc-weekday {
  text-align: center;
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
  opacity: 0.72;
}
.tc-grid {
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  gap: 0.35rem;
  margin-bottom: 1rem;
}
.tc-cell {
  min-height: 4.5rem;
  padding: 0.4rem 0.45rem;
  border-radius: 0.5rem;
  border: 1px solid rgba(148, 163, 184, 0.16);
  background: rgba(15, 23, 42, 0.42);
  color: inherit;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  align-items: flex-start;
  text-align: left;
  font-size: 0.78rem;
}
.tc-cell-empty {
  background: transparent;
  border-color: transparent;
}
.tc-cell-idle {
  opacity: 0.48;
}
.tc-cell-win {
  cursor: pointer;
  border-color: rgba(52, 211, 153, 0.48);
  background: rgba(16, 185, 129, 0.14);
}
.tc-cell-loss {
  cursor: pointer;
  border-color: rgba(248, 113, 113, 0.48);
  background: rgba(239, 68, 68, 0.14);
}
.tc-cell-flat {
  cursor: pointer;
  border-color: rgba(148, 163, 184, 0.45);
  background: rgba(148, 163, 184, 0.12);
}
.tc-cell-selected {
  box-shadow: 0 0 0 2px #38bdf8;
  border-color: #38bdf8;
}
.tc-cell-top {
  width: 100%;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.25rem;
}
.tc-cell-num {
  font-weight: 700;
  font-size: 0.78rem;
}
.tc-cell-sessions {
  display: inline-flex;
  gap: 0.15rem;
}
.tc-sess-chip {
  font-size: 0.62rem;
  font-weight: 700;
  padding: 0.05rem 0.25rem;
  border-radius: 0.25rem;
  background: rgba(15, 23, 42, 0.65);
  border: 1px solid rgba(148, 163, 184, 0.3);
}
.tc-cell-pnl {
  font-size: 0.82rem;
  font-variant-numeric: tabular-nums;
  word-break: break-word;
}
.tc-cell-win .tc-cell-pnl {
  color: #34d399;
}
.tc-cell-loss .tc-cell-pnl {
  color: #f87171;
}
.tc-cell-wl {
  font-size: 0.68rem;
  opacity: 0.85;
}
.tc-cell-none {
  opacity: 0.4;
}
.tc-detail-box {
  padding: 0.8rem 0.9rem;
  border-radius: 0.6rem;
  border: 1px solid rgba(148, 163, 184, 0.24);
  background: rgba(15, 23, 42, 0.55);
}
.tc-detail-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.65rem;
}
.tc-detail-totals {
  display: flex;
  flex-wrap: wrap;
  gap: 0.8rem;
  font-size: 0.84rem;
  font-variant-numeric: tabular-nums;
}
.tc-table-scroll {
  overflow-x: auto;
}
.tc-side-pill {
  display: inline-block;
  padding: 0.1rem 0.4rem;
  border-radius: 0.3rem;
  font-size: 0.72rem;
  font-weight: 700;
}
.tc-side-buy {
  background: rgba(16, 185, 129, 0.2);
  color: #34d399;
}
.tc-side-sell {
  background: rgba(239, 68, 68, 0.2);
  color: #f87171;
}
@media (max-width: 680px) {
  .tc-cell {
    min-height: 3.6rem;
    padding: 0.25rem;
  }
  .tc-cell-pnl {
    font-size: 0.68rem;
  }
  .tc-cell-sessions {
    display: none;
  }
}
`;
