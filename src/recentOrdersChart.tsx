import React, { useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  build30DayOrderTrend,
  type LanguageCode,
  type RecentOrderInput,
} from './utils/orderTrends';

const STORAGE_ORDERS_KEY = 'carevault_recent_orders_v1';
const STORAGE_LANG_KEY = 'carevault_lang_v1';

interface OrdersUpdatedDetail {
  orders?: RecentOrderInput[];
  lang?: string;
}

function readOrdersFromStorage(): RecentOrderInput[] {
  try {
    const raw = localStorage.getItem(STORAGE_ORDERS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function readLangFromStorage(): LanguageCode {
  try {
    return localStorage.getItem(STORAGE_LANG_KEY) === 'ar' ? 'ar' : 'en';
  } catch {
    return 'en';
  }
}

const CHART_COPY = {
  en: {
    title: '30-Day Order Status Summary',
    subtitle: 'Daily breakdown of Pending, Confirmed, and Delivered WhatsApp orders over the past 30 days.',
    totalOrders: '30d Total',
    Pending: 'Pending',
    Confirmed: 'Confirmed',
    Delivered: 'Delivered',
    emptyOverlay: 'Click Buy Now via WhatsApp on any medicine to plot live 30-day order activity.',
  },
  ar: {
    title: 'ملخص حالة الطلبات (آخر 30 يوماً)',
    subtitle: 'توزيع يومي لحالات الطلبات عبر واتساب: قيد الانتظار، تم التأكيد، وتم التوصيل خلال آخر 30 يوماً.',
    totalOrders: 'إجمالي 30 يوماً',
    Pending: 'قيد الانتظار',
    Confirmed: 'تم التأكيد',
    Delivered: 'تم التوصيل',
    emptyOverlay: 'اضغط على «اطلب الآن عبر واتساب» لأي دواء لعرض نشاط الطلبات خلال 30 يوماً.',
  },
} as const;

interface CustomTooltipProps {
  active?: boolean;
  label?: string;
  payload?: Array<{
    name?: string;
    value?: number;
    color?: string;
    dataKey?: string;
  }>;
  lang: LanguageCode;
}

function OrderTrendTooltip({ active, payload, label, lang }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const copy = CHART_COPY[lang];
  const rows = payload.filter((entry) => typeof entry.value === 'number');
  return (
    <div
      dir={lang === 'ar' ? 'rtl' : 'ltr'}
      className="bg-white border border-slate-200 rounded-lg shadow-md px-3 py-2 text-xs text-slate-800"
    >
      <p className="font-semibold text-slate-900 mb-1.5">{label}</p>
      <div className="space-y-1">
        {rows.map((entry) => {
          const key = entry.dataKey as 'Pending' | 'Confirmed' | 'Delivered';
          const statusLabel = copy[key] || entry.name || key;
          return (
            <div key={key} className="flex items-center justify-between gap-4">
              <span className="inline-flex items-center gap-1.5 text-slate-600">
                <span
                  className="w-2 h-2 rounded-full inline-block"
                  style={{ backgroundColor: entry.color }}
                />
                <span>{statusLabel}</span>
              </span>
              <span className="font-mono font-semibold text-slate-900 tabular-nums">
                {entry.value}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function RecentOrdersTrendChart() {
  const [orders, setOrders] = useState<RecentOrderInput[]>(readOrdersFromStorage);
  const [lang, setLang] = useState<LanguageCode>(readLangFromStorage);
  const [chartWidth, setChartWidth] = useState<number>(0);
  const chartContainerRef = React.useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const handleUpdate = (event: Event) => {
      const custom = event as CustomEvent<OrdersUpdatedDetail>;
      if (custom.detail && Array.isArray(custom.detail.orders)) {
        setOrders(custom.detail.orders);
      } else {
        setOrders(readOrdersFromStorage());
      }
      if (custom.detail && custom.detail.lang) {
        setLang(custom.detail.lang === 'ar' ? 'ar' : 'en');
      } else {
        setLang(readLangFromStorage());
      }
    };

    window.addEventListener('carevault:orders-updated', handleUpdate);
    return () => {
      window.removeEventListener('carevault:orders-updated', handleUpdate);
    };
  }, []);

  useEffect(() => {
    const node = chartContainerRef.current;
    if (!node || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const w = Math.round(entry.contentRect.width);
      if (w > 0) {
        setChartWidth((prev) => (prev !== w ? w : prev));
      }
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  const summary = useMemo(() => build30DayOrderTrend(orders, Date.now(), lang), [orders, lang]);
  const copy = CHART_COPY[lang];
  const hasOrders = summary.totals.total > 0;

  return (
    <div
      ref={chartContainerRef}
      data-testid="recent-orders-trend-chart"
      className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-4"
    >
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-4">
        <div>
          <h3 className="font-display text-sm font-semibold text-slate-900">
            {copy.title}
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">{copy.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="inline-flex items-center gap-1.5 text-slate-700 font-medium tabular-nums">
            <span className="w-2.5 h-2.5 rounded-sm bg-amber-500 inline-block" />
            <span>{copy.Pending}:</span>
            <strong className="font-mono text-slate-900">{summary.totals.Pending}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-700 font-medium tabular-nums">
            <span className="w-2.5 h-2.5 rounded-sm bg-sky-600 inline-block" />
            <span>{copy.Confirmed}:</span>
            <strong className="font-mono text-slate-900">{summary.totals.Confirmed}</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-700 font-medium tabular-nums">
            <span className="w-2.5 h-2.5 rounded-sm bg-teal-600 inline-block" />
            <span>{copy.Delivered}:</span>
            <strong className="font-mono text-slate-900">{summary.totals.Delivered}</strong>
          </span>
          <span className="text-slate-400" aria-hidden="true">|</span>
          <span className="text-slate-600 font-medium tabular-nums">
            {copy.totalOrders}:{' '}
            <strong className="font-mono text-slate-900">{summary.totals.total}</strong>
          </span>
        </div>
      </div>

      <div dir="ltr" className="relative w-full h-[210px]">
        {chartWidth > 0 && (
          <ResponsiveContainer width="100%" height={210} minWidth={0}>
            <BarChart
              data={summary.days}
              margin={{ top: 8, right: 8, left: -22, bottom: 0 }}
              barCategoryGap="22%"
            >
              <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e2e8f0" />
              <XAxis
                dataKey="label"
                tick={{ fontSize: 10.5, fill: '#64748b' }}
                axisLine={{ stroke: '#cbd5e1' }}
                tickLine={false}
                interval="preserveStartEnd"
                minTickGap={32}
              />
              <YAxis
                allowDecimals={false}
                domain={[0, (dataMax: number) => Math.max(4, dataMax + 1)]}
                tick={{ fontSize: 11, fill: '#64748b' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                cursor={{ fill: 'rgba(13, 148, 136, 0.06)' }}
                content={<OrderTrendTooltip lang={lang} />}
              />
              <Bar
                dataKey="Pending"
                name={copy.Pending}
                stackId="orders"
                fill="#f59e0b"
                radius={[0, 0, 0, 0]}
              />
              <Bar
                dataKey="Confirmed"
                name={copy.Confirmed}
                stackId="orders"
                fill="#0284c7"
                radius={[0, 0, 0, 0]}
              />
              <Bar
                dataKey="Delivered"
                name={copy.Delivered}
                stackId="orders"
                fill="#0d9488"
                radius={[3, 3, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        )}

        {!hasOrders && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center px-4">
            <span className="bg-white/95 border border-slate-200 rounded-lg px-3.5 py-2 text-xs text-slate-600 shadow-sm text-center">
              {copy.emptyOverlay}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

const mountNode = document.getElementById('recent-orders-chart-root');
if (mountNode) {
  createRoot(mountNode).render(
    <React.StrictMode>
      <RecentOrdersTrendChart />
    </React.StrictMode>,
  );
}
