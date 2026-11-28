export type OrderStatus = 'Pending' | 'Confirmed' | 'Delivered';
export type LanguageCode = 'en' | 'ar';

export interface RecentOrderInput {
  id: string;
  name?: string;
  price?: string;
  orderedAt: number;
  status?: string;
}

export interface DailyOrderPoint {
  dateKey: string;
  label: string;
  Pending: number;
  Confirmed: number;
  Delivered: number;
  total: number;
}

export interface OrderTrendSummary {
  days: DailyOrderPoint[];
  totals: {
    Pending: number;
    Confirmed: number;
    Delivered: number;
    total: number;
  };
}

export function normalizeTrendStatus(status?: string): OrderStatus {
  if (status === 'Confirmed' || status === 'Delivered' || status === 'Pending') {
    return status;
  }
  return 'Pending';
}

export function toLocalDateKey(timestampMs: number): string {
  const d = new Date(timestampMs);
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

export function build30DayOrderTrend(
  orders: RecentOrderInput[],
  nowMs: number = Date.now(),
  lang: LanguageCode = 'en',
): OrderTrendSummary {
  const anchor = new Date(nowMs);
  anchor.setHours(12, 0, 0, 0);

  const locale = lang === 'ar' ? 'ar-AE-u-nu-latn' : 'en-US';
  const formatter = new Intl.DateTimeFormat(locale, {
    month: 'short',
    day: 'numeric',
  });

  const days: DailyOrderPoint[] = [];
  const byDateKey = new Map<string, DailyOrderPoint>();

  for (let offset = 29; offset >= 0; offset -= 1) {
    const dayDate = new Date(anchor);
    dayDate.setDate(anchor.getDate() - offset);
    const dateKey = toLocalDateKey(dayDate.getTime());
    const point: DailyOrderPoint = {
      dateKey,
      label: formatter.format(dayDate),
      Pending: 0,
      Confirmed: 0,
      Delivered: 0,
      total: 0,
    };
    days.push(point);
    byDateKey.set(dateKey, point);
  }

  const totals = {
    Pending: 0,
    Confirmed: 0,
    Delivered: 0,
    total: 0,
  };

  for (const order of Array.isArray(orders) ? orders : []) {
    if (!order || typeof order.orderedAt !== 'number' || !Number.isFinite(order.orderedAt)) {
      continue;
    }
    const key = toLocalDateKey(order.orderedAt);
    const bucket = byDateKey.get(key);
    if (!bucket) continue;

    const status = normalizeTrendStatus(order.status);
    bucket[status] += 1;
    bucket.total += 1;
    totals[status] += 1;
    totals.total += 1;
  }

  return { days, totals };
}
