import test from 'node:test';
import assert from 'node:assert/strict';
import { build30DayOrderTrend, normalizeTrendStatus, toLocalDateKey } from './orderTrends';

test('normalizeTrendStatus defaults invalid statuses to Pending', () => {
  assert.equal(normalizeTrendStatus('Pending'), 'Pending');
  assert.equal(normalizeTrendStatus('Confirmed'), 'Confirmed');
  assert.equal(normalizeTrendStatus('Delivered'), 'Delivered');
  assert.equal(normalizeTrendStatus('Unknown'), 'Pending');
  assert.equal(normalizeTrendStatus(undefined), 'Pending');
});

test('build30DayOrderTrend produces 30 days ending at anchor and aggregates statuses within window', () => {
  const now = new Date(2026, 10, 17, 14, 0, 0).getTime(); // Nov 17, 2026
  const twoDaysAgo = new Date(2026, 10, 15, 10, 30, 0).getTime();
  const twentyNineDaysAgo = new Date(2026, 9, 19, 9, 0, 0).getTime(); // Oct 19, 2026 (day 0)
  const thirtyOneDaysAgo = new Date(2026, 9, 17, 9, 0, 0).getTime(); // Out of 30-day window

  const orders = [
    { id: 'o1', orderedAt: now, status: 'Pending' },
    { id: 'o2', orderedAt: now - 1000, status: 'Confirmed' },
    { id: 'o3', orderedAt: twoDaysAgo, status: 'Delivered' },
    { id: 'o4', orderedAt: twentyNineDaysAgo, status: 'Confirmed' },
    { id: 'o5', orderedAt: thirtyOneDaysAgo, status: 'Delivered' },
  ];

  const summary = build30DayOrderTrend(orders, now, 'en');
  assert.equal(summary.days.length, 30);
  assert.equal(summary.days[0].dateKey, toLocalDateKey(twentyNineDaysAgo));
  assert.equal(summary.days[29].dateKey, toLocalDateKey(now));

  assert.equal(summary.days[29].Pending, 1);
  assert.equal(summary.days[29].Confirmed, 1);
  assert.equal(summary.days[29].Delivered, 0);
  assert.equal(summary.days[29].total, 2);

  assert.equal(summary.days[27].Delivered, 1);
  assert.equal(summary.days[0].Confirmed, 1);

  // Order from 31 days ago is excluded
  assert.deepEqual(summary.totals, {
    Pending: 1,
    Confirmed: 2,
    Delivered: 1,
    total: 4,
  });
});

test('build30DayOrderTrend handles empty order lists cleanly', () => {
  const now = new Date(2026, 10, 17, 12, 0, 0).getTime();
  const summary = build30DayOrderTrend([], now, 'ar');
  assert.equal(summary.days.length, 30);
  assert.deepEqual(summary.totals, {
    Pending: 0,
    Confirmed: 0,
    Delivered: 0,
    total: 0,
  });
});
