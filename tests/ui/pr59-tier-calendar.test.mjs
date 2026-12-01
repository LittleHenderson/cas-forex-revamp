import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  STATIC_TIER_CALENDAR,
  createDefaultTierCalendarUiState,
  normalizeTierCalendar,
  renderTierCalendarPanel,
  resolveCockpitTierCalendar,
} from '../../ui/src/tier-calendar-panel.mjs';
import { renderApp } from '../../ui/src/render.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');

const SAMPLE_PAYLOAD = {
  schema: 'cas-forex.tier-calendar/1',
  timezone: 'America/Los_Angeles',
  selected_month: '2026-12',
  selected_tier_id: 'ALL',
  available_months: ['2026-12', '2026-11'],
  tiers: [
    {
      tier_id: 'TIER_1_CURRENT',
      label: 'Current Barbell ($300,000)',
      starting_capital_usd: '300000.00',
      balance_usd: '308541.56',
      equity_usd: '308541.56',
      month_net_pnl_usd: '29971.99',
      month_gross_won_usd: '45000.00',
      month_gross_lost_usd: '-15028.01',
      month_wins: 9,
      month_losses: 7,
      month_breakeven: 0,
      month_trades: 16,
    },
    {
      tier_id: 'TIER_2_1000',
      label: 'Tier $1,000 Starter',
      starting_capital_usd: '1000.00',
      balance_usd: '1116.34',
      equity_usd: '1116.34',
      month_net_pnl_usd: '103.47',
      month_gross_won_usd: '200.00',
      month_gross_lost_usd: '-96.53',
      month_wins: 9,
      month_losses: 7,
      month_breakeven: 0,
      month_trades: 16,
    },
  ],
  month_summary: {
    total_trades: 32,
    wins: 18,
    losses: 14,
    breakeven: 0,
    win_rate_pct: '56.25',
    net_pnl_usd: '30075.46',
    gross_won_usd: '45200.00',
    gross_lost_usd: '-15124.54',
    best_day_date: '2026-12-01',
    best_day_net_usd: '30075.46',
    worst_day_date: '2026-12-01',
    worst_day_net_usd: '30075.46',
    by_session: {
      ASIA: { session: 'ASIA', label: 'Asia', trades: 4, wins: 4, losses: 0, breakeven: 0, net_pnl_usd: '6000.00' },
      LONDON: { session: 'LONDON', label: 'London', trades: 12, wins: 6, losses: 6, breakeven: 0, net_pnl_usd: '4075.46' },
      NEW_YORK: { session: 'NEW_YORK', label: 'New York', trades: 16, wins: 8, losses: 8, breakeven: 0, net_pnl_usd: '20000.00' },
    },
  },
  days: [
    {
      date: '2026-12-01',
      day_of_month: 1,
      weekday_label: 'Tue',
      net_pnl_usd: '30075.46',
      gross_won_usd: '45200.00',
      gross_lost_usd: '-15124.54',
      trades_count: 2,
      wins: 1,
      losses: 1,
      breakeven: 0,
      sessions: ['ASIA', 'NEW_YORK'],
      markets: ['EURUSD', 'GBPUSD'],
      session_breakdown: {
        ASIA: { session: 'ASIA', label: 'Asia', trades: 1, wins: 1, losses: 0, net_pnl_usd: '31296.65' },
        LONDON: { session: 'LONDON', label: 'London', trades: 0, wins: 0, losses: 0, net_pnl_usd: '0.00' },
        NEW_YORK: { session: 'NEW_YORK', label: 'New York', trades: 1, wins: 0, losses: 1, net_pnl_usd: '-1221.19' },
      },
      trades: [
        {
          trade_id: 'ttr-1',
          tier_id: 'TIER_1_CURRENT',
          tier_label: 'Current Barbell ($300,000)',
          symbol: 'EURUSD',
          side: 'SELL',
          session: 'ASIA',
          session_label: 'Asia',
          date_pacific: '2026-12-01',
          time_pacific: '05:11:45 PM PST',
          closed_at_pacific: '2026-12-01 17:11:45 PST',
          closed_at_utc: '2026-12-02T01:11:45Z',
          opened_at_pacific: '2026-12-01 15:00:09 PST',
          net_pnl_usd: '31296.65',
          commission_usd: '1162.22',
          entry_price: '1.09344',
          exit_price: '1.09152',
          close_reason: 'TAKE_PROFIT',
        },
        {
          trade_id: 'ttr-2',
          tier_id: 'TIER_2_1000',
          tier_label: 'Tier $1,000 Starter',
          symbol: 'GBPUSD',
          side: 'BUY',
          session: 'NEW_YORK',
          session_label: 'New York',
          date_pacific: '2026-12-01',
          time_pacific: '07:04:45 AM PST',
          closed_at_pacific: '2026-12-01 07:04:45 PST',
          closed_at_utc: '2026-12-01T15:04:45Z',
          opened_at_pacific: '2026-12-01 06:30:00 PST',
          net_pnl_usd: '-1221.19',
          commission_usd: '12.50',
          entry_price: '1.30743',
          exit_price: '1.30842',
          close_reason: 'STOP_LOSS',
        },
      ],
      trades_truncated: false,
    },
  ],
};

test('PR #59: STATIC_TIER_CALENDAR defaults safely to standby empty state', () => {
  const norm = normalizeTierCalendar(null);
  assert.equal(norm.connected, false);
  assert.equal(norm.selectedTierId, 'ALL');
  assert.equal(norm.days.length, 0);
  const html = renderTierCalendarPanel(STATIC_TIER_CALENDAR, createDefaultTierCalendarUiState());
  assert.match(html, /Tier Performance Calendar/);
  assert.doesNotMatch(html, /\sstyle=/i);
});

test('PR #59: renders exact USD wins/losses, Pacific time, markets, BUY/SELL, and sessions with filtering', () => {
  const norm = normalizeTierCalendar(SAMPLE_PAYLOAD);
  assert.equal(norm.connected, true);
  assert.equal(norm.selectedMonth, '2026-12');
  const htmlAll = renderTierCalendarPanel(norm, { selectedTierId: 'ALL', selectedMonth: '2026-12', selectedDate: '2026-12-01', selectedSession: 'ALL' });
  assert.match(htmlAll, /December 2026/);
  assert.match(htmlAll, /\+\$30,075\.46/);
  assert.match(htmlAll, /\+\$31,296\.65/);
  assert.match(htmlAll, /-\$1,221\.19/);
  assert.match(htmlAll, /05:11:45 PM PST/);
  assert.match(htmlAll, /EURUSD/);
  assert.match(htmlAll, /GBPUSD/);
  assert.match(htmlAll, /Asia/);
  assert.match(htmlAll, /New York/);
  assert.doesNotMatch(htmlAll, /\sstyle=/i);

  const htmlAsia = renderTierCalendarPanel(norm, { selectedTierId: 'ALL', selectedMonth: '2026-12', selectedDate: '2026-12-01', selectedSession: 'ASIA' });
  assert.match(htmlAsia, /EURUSD/);
  assert.doesNotMatch(htmlAsia, /07:04:45 AM PST/);
});

test('PR #59: escapes hostile XSS strings and obeys strict CSP, zero innerHTML, and LF hygiene', () => {
  const hostile = structuredClone(SAMPLE_PAYLOAD);
  hostile.days[0].trades[0].symbol = '<img src=x onerror=alert(1)>';
  hostile.days[0].trades[0].close_reason = '<script>evil()</script>';
  const html = renderTierCalendarPanel(resolveCockpitTierCalendar({ tierCalendar: hostile }), createDefaultTierCalendarUiState());
  assert.doesNotMatch(html, /<script>/i);
  assert.doesNotMatch(html, /<img\s/i);
  assert.match(html, /&lt;script&gt;/);

  const panelPath = path.join(repoRoot, 'ui/src/tier-calendar-panel.mjs');
  const raw = fs.readFileSync(panelPath);
  assert.equal(raw.includes(0x0d), false, 'tier-calendar-panel.mjs must be LF-only (0 CR)');
  const txt = raw.toString('utf8');
  assert.doesNotMatch(txt, /\binnerHTML\b|\bouterHTML\b/);
  assert.doesNotMatch(txt, /\sstyle=/i);

  const appTxt = fs.readFileSync(path.join(repoRoot, 'ui/src/app.mjs'), 'utf8');
  assert.match(appTxt, /\/api\/parallel-tiers\/calendar/);
  assert.equal(typeof renderApp, 'function');
});
