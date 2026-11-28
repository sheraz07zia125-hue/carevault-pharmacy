import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const htmlContent = fs.readFileSync(path.resolve('index.html'), 'utf-8');

function extractFn(name) {
  const regex = new RegExp(`function ${name}\\([^)]*\\)\\s*\\{[\\s\\S]*?\\n\\s{8}\\}`);
  const match = htmlContent.match(regex);
  assert.ok(match, `Expected function ${name} to exist in index.html`);
  return match[0];
}

const DEFAULT_WHATSAPP_NUMBER = '923001234567';
const helpersFactory = new Function(
  'DEFAULT_WHATSAPP_NUMBER',
  `
  ${extractFn('sanitizePhoneNumber')}
  ${extractFn('detectCountryCodeFromNumber')}
  ${extractFn('combineCountryAndPhone')}
  ${extractFn('resolveProductImageUrl')}
  ${extractFn('buildWhatsAppUrl')}
  ${extractFn('parsePriceValue')}
  ${extractFn('getPriceBounds')}
  ${extractFn('normalizeLanguage')}
  ${extractFn('formatAedPrice')}
  ${extractFn('formatBoundLabel')}
  ${extractFn('migrateProductsToAed')}
  ${extractFn('filterProducts')}
  ${extractFn('sortProducts')}
  ${extractFn('validateProductForm')}
  ${extractFn('normalizeOrderStatus')}
  ${extractFn('getNextOrderStatus')}
  ${extractFn('toggleRecentOrderStatus')}
  ${extractFn('recordRecentOrder')}
  ${extractFn('formatOrderTime')}
  ${extractFn('filterVisibleProducts')}
  ${extractFn('setOrderStatusInList')}
  ${extractFn('toggleProductVisibilityInList')}
  ${extractFn('updateProductInList')}
  ${extractFn('normalizeStoreSettings')}
  ${extractFn('computeStoreAnalytics')}
  ${extractFn('slugifyBlogTitle')}
  ${extractFn('estimateReadingTime')}
  ${extractFn('validateBlogPostForm')}
  ${extractFn('filterPublishedBlogs')}
  ${extractFn('buildBlogSchemaGraph')}
  ${extractFn('generateSitemapXml')}
  ${extractFn('sanitizeMediaUrl')}
  return {
    sanitizePhoneNumber,
    detectCountryCodeFromNumber,
    combineCountryAndPhone,
    resolveProductImageUrl,
    buildWhatsAppUrl,
    parsePriceValue,
    getPriceBounds,
    normalizeLanguage,
    formatAedPrice,
    formatBoundLabel,
    migrateProductsToAed,
    filterProducts,
    sortProducts,
    validateProductForm,
    normalizeOrderStatus,
    getNextOrderStatus,
    toggleRecentOrderStatus,
    recordRecentOrder,
    formatOrderTime,
    filterVisibleProducts,
    setOrderStatusInList,
    toggleProductVisibilityInList,
    updateProductInList,
    normalizeStoreSettings,
    computeStoreAnalytics,
    slugifyBlogTitle,
    estimateReadingTime,
    validateBlogPostForm,
    filterPublishedBlogs,
    buildBlogSchemaGraph,
    generateSitemapXml,
    sanitizeMediaUrl,
  };
`,
);

const {
  sanitizePhoneNumber,
  detectCountryCodeFromNumber,
  combineCountryAndPhone,
  resolveProductImageUrl,
  buildWhatsAppUrl,
  parsePriceValue,
  getPriceBounds,
  normalizeLanguage,
  formatAedPrice,
  formatBoundLabel,
  migrateProductsToAed,
  filterProducts,
  sortProducts,
  validateProductForm,
  normalizeOrderStatus,
  getNextOrderStatus,
  toggleRecentOrderStatus,
  recordRecentOrder,
  formatOrderTime,
  filterVisibleProducts,
  setOrderStatusInList,
  toggleProductVisibilityInList,
  updateProductInList,
  normalizeStoreSettings,
  computeStoreAnalytics,
  slugifyBlogTitle,
  estimateReadingTime,
  validateBlogPostForm,
  filterPublishedBlogs,
  buildBlogSchemaGraph,
  generateSitemapXml,
  sanitizeMediaUrl,
} = helpersFactory(DEFAULT_WHATSAPP_NUMBER);

test('sanitizePhoneNumber strips spaces, plus signs, dashes, and leading 00 international prefix', () => {
  assert.equal(sanitizePhoneNumber('+92 300-123 4567'), '923001234567');
  assert.equal(sanitizePhoneNumber('00971 50 123 4567'), '971501234567');
  assert.equal(sanitizePhoneNumber(''), '');
});

test('combineCountryAndPhone and detectCountryCodeFromNumber handle any country code cleanly', () => {
  const known = ['971', '92', '44', '1', '966'];
  // Strips local leading 0 when country selected
  assert.equal(combineCountryAndPhone('971', '050 123 4567'), '971501234567');
  assert.equal(combineCountryAndPhone('44', '07700 900077'), '447700900077');
  assert.equal(combineCountryAndPhone('1', '(415) 555-0199'), '14155550199');
  // Avoids doubling country code if already present
  assert.equal(combineCountryAndPhone('971', '971501234567'), '971501234567');
  // Explicit + or 00 overrides dropdown so pasting any country works directly
  assert.equal(combineCountryAndPhone('971', '+81 90-1234-5678'), '819012345678');
  assert.equal(combineCountryAndPhone('92', '0033 6 12 34 56 78'), '33612345678');
  // Custom option supports any unlisted country code
  assert.equal(combineCountryAndPhone('custom', '+55 11 98765-4321'), '5511987654321');

  assert.deepEqual(detectCountryCodeFromNumber('971501234567', known), {
    countryCode: '971',
    localNumber: '501234567',
  });
  assert.deepEqual(detectCountryCodeFromNumber('819012345678', known), {
    countryCode: 'custom',
    localNumber: '819012345678',
  });
});

test('buildWhatsAppUrl generates exact wa.me order link with encoded text', () => {
  const url = buildWhatsAppUrl('+92 300 1234567', 'Anafen Analgesic 500mg', '$12.50');
  assert.equal(
    url,
    'https://wa.me/923001234567?text=Hello%2C%20I%20want%20to%20order%3A%20Anafen%20Analgesic%20500mg%20-%20Price%3A%20%2412.50',
  );
  assert.equal(
    decodeURIComponent(url.split('?text=')[1]),
    'Hello, I want to order: Anafen Analgesic 500mg - Price: $12.50',
  );
});

test('resolveProductImageUrl and buildWhatsAppUrl attach full product photo URL when provided', () => {
  assert.equal(
    resolveProductImageUrl('/src/assets/images/med_pain.jpg', 'https://carevault.ae/'),
    'https://carevault.ae/src/assets/images/med_pain.jpg',
  );
  assert.equal(
    resolveProductImageUrl('https://cdn.example.com/item.jpg', 'https://carevault.ae'),
    'https://cdn.example.com/item.jpg',
  );
  assert.equal(resolveProductImageUrl('data:image/png;base64,abc', 'https://carevault.ae'), '');

  const urlWithPhoto = buildWhatsAppUrl(
    '923001234567',
    'Anafen Analgesic 500mg',
    'AED 45.00',
    '/src/assets/images/med_pain.jpg',
    'https://carevault.ae',
  );
  assert.equal(
    decodeURIComponent(urlWithPhoto.split('?text=')[1]),
    'Hello, I want to order: Anafen Analgesic 500mg - Price: AED 45.00\nProduct Photo: https://carevault.ae/src/assets/images/med_pain.jpg',
  );
});

test('parsePriceValue and getPriceBounds extract numeric price ranges safely', () => {
  assert.equal(parsePriceValue('$12.50'), 12.5);
  assert.equal(parsePriceValue('PKR 1,450'), 1450);
  assert.equal(parsePriceValue('Free'), null);

  const bounds = getPriceBounds([
    { price: '$12.50' },
    { price: '$34.00' },
    { price: '$18.00' },
  ]);
  assert.deepEqual(bounds, { min: 12, max: 34 });
  assert.deepEqual(getPriceBounds([]), { min: 0, max: 100 });
});

test('filterProducts filters by category, search query, and min/max price range', () => {
  const sample = [
    { name: 'Anafen 500mg', category: 'Pain Relief', description: 'Analgesic tablets', price: '$12.50' },
    { name: 'Vitamin C & Zinc', category: 'Vitamins & Immunity', description: 'Immune capsules', price: '$18.00' },
    { name: 'Respira Syrup', category: 'Respiratory', description: 'Cough relief', price: '$14.75' },
  ];

  assert.equal(filterProducts(sample, '', 'All').length, 3);
  assert.equal(filterProducts(sample, '', 'Respiratory').length, 1);
  assert.equal(filterProducts(sample, 'immune', 'All')[0].name, 'Vitamin C & Zinc');
  assert.equal(filterProducts(sample, 'immune', 'Pain Relief').length, 0);
  assert.deepEqual(
    filterProducts(sample, '', 'All', 14, 19).map((p) => p.name),
    ['Vitamin C & Zinc', 'Respira Syrup'],
  );
  assert.equal(filterProducts(sample, '', 'All', 20, 30).length, 0);
});

test('sortProducts sorts by price (low/high) and alphabetically without mutating source', () => {
  const sample = [
    { name: 'Vitamin C', nameAr: 'فيتامين', price: 'AED 65.00' },
    { name: 'Anafen', nameAr: 'أندول', price: 'AED 45.00' },
    { name: 'Clinicare', nameAr: 'ميزان', price: 'AED 125.00' },
  ];

  assert.deepEqual(
    sortProducts(sample, 'default', 'en').map((p) => p.name),
    ['Vitamin C', 'Anafen', 'Clinicare'],
  );
  assert.deepEqual(
    sortProducts(sample, 'price-asc', 'en').map((p) => p.name),
    ['Anafen', 'Vitamin C', 'Clinicare'],
  );
  assert.deepEqual(
    sortProducts(sample, 'price-desc', 'en').map((p) => p.name),
    ['Clinicare', 'Vitamin C', 'Anafen'],
  );
  assert.deepEqual(
    sortProducts(sample, 'name-asc', 'en').map((p) => p.name),
    ['Anafen', 'Clinicare', 'Vitamin C'],
  );
  assert.deepEqual(
    sortProducts(sample, 'name-desc', 'en').map((p) => p.name),
    ['Vitamin C', 'Clinicare', 'Anafen'],
  );
  // Original array remains untouched
  assert.equal(sample[0].name, 'Vitamin C');
});

test('validateProductForm rejects empty required fields and accepts valid product input', () => {
  const bad = validateProductForm({ name: '', price: ' ', category: '', description: '' });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.name);
  assert.ok(bad.errors.price);
  assert.ok(bad.errors.category);
  assert.ok(bad.errors.description);

  const good = validateProductForm({
    name: 'Ibuprofen 400mg',
    price: '$11.00',
    category: 'Pain Relief',
    description: '24 coated caplets.',
  });
  assert.equal(good.valid, true);
  assert.deepEqual(good.errors, {});
});

test('recordRecentOrder deduplicates by id, puts newest first, sets Pending status, and caps max items', () => {
  const p1 = { id: 'p1', name: 'Anafen', category: 'Pain Relief', price: '$12.50' };
  const p2 = { id: 'p2', name: 'Respira', category: 'Respiratory', price: '$14.75' };
  const p3 = { id: 'p3', name: 'Aeriston', category: 'Allergy Care', price: '$19.50' };

  let history = recordRecentOrder([], p1, 1000, 2);
  assert.equal(history[0].status, 'Pending');
  history = recordRecentOrder(history, p2, 2000, 2);
  assert.deepEqual(history.map((i) => i.id), ['p2', 'p1']);

  // Clicking p1 again moves p1 to the front with updated timestamp without duplicate
  history = recordRecentOrder(history, p1, 3000, 2);
  assert.deepEqual(history.map((i) => i.id), ['p1', 'p2']);
  assert.equal(history[0].orderedAt, 3000);
  assert.equal(history[0].status, 'Pending');

  // Adding p3 trims oldest beyond limit 2
  history = recordRecentOrder(history, p3, 4000, 2);
  assert.deepEqual(history.map((i) => i.id), ['p3', 'p1']);
});

test('normalizeOrderStatus, getNextOrderStatus, and toggleRecentOrderStatus cycle Pending -> Confirmed -> Delivered -> Pending', () => {
  assert.equal(normalizeOrderStatus(undefined), 'Pending');
  assert.equal(normalizeOrderStatus('Shipped'), 'Pending');
  assert.equal(normalizeOrderStatus('Confirmed'), 'Confirmed');
  assert.equal(normalizeOrderStatus('Delivered'), 'Delivered');

  assert.equal(getNextOrderStatus('Pending'), 'Confirmed');
  assert.equal(getNextOrderStatus('Confirmed'), 'Delivered');
  assert.equal(getNextOrderStatus('Delivered'), 'Pending');
  assert.equal(getNextOrderStatus('Unknown'), 'Confirmed');

  let orders = [
    { id: 'p1', name: 'Anafen', status: 'Pending' },
    { id: 'p2', name: 'Respira', status: 'Confirmed' },
  ];

  orders = toggleRecentOrderStatus(orders, 'p1');
  assert.equal(orders[0].status, 'Confirmed');
  assert.equal(orders[1].status, 'Confirmed');

  orders = toggleRecentOrderStatus(orders, 'p1');
  assert.equal(orders[0].status, 'Delivered');

  orders = toggleRecentOrderStatus(orders, 'p1');
  assert.equal(orders[0].status, 'Pending');
});

test('normalizeLanguage, formatAedPrice, formatBoundLabel, and migrateProductsToAed handle AED & Arabic formatting', () => {
  assert.equal(normalizeLanguage('ar'), 'ar');
  assert.equal(normalizeLanguage('en'), 'en');
  assert.equal(normalizeLanguage('fr'), 'en');

  assert.equal(formatAedPrice('AED 45.00', 'en'), 'AED 45.00');
  assert.equal(formatAedPrice('AED 45.00', 'ar'), '45.00 د.إ');
  assert.equal(formatAedPrice('65.5', 'en'), 'AED 65.50');
  assert.equal(formatBoundLabel(125, 'en'), 'AED 125');
  assert.equal(formatBoundLabel(125, 'ar'), '125 د.إ');

  const defaults = [
    { id: 'med-anafen-500', price: 'AED 45.00', nameAr: 'مسكن أنافين', descriptionAr: 'وصف' },
  ];
  const migrated = migrateProductsToAed([{ id: 'med-anafen-500', price: '$12.50' }], defaults);
  assert.equal(migrated[0].price, 'AED 45.00');
  assert.equal(migrated[0].nameAr, 'مسكن أنافين');
});

test('formatOrderTime formats relative elapsed minutes, hours, and days in English and Arabic', () => {
  const now = 1_700_000_000_000;
  assert.equal(formatOrderTime(now - 20_000, now, 'en'), 'Just now');
  assert.equal(formatOrderTime(now - 5 * 60_000, now, 'en'), '5m ago');
  assert.equal(formatOrderTime(now - 2 * 3600_000, now, 'en'), '2h ago');
  assert.equal(formatOrderTime(now - 3 * 86400_000, now, 'en'), '3d ago');

  assert.equal(formatOrderTime(now - 20_000, now, 'ar'), 'الآن');
  assert.equal(formatOrderTime(now - 5 * 60_000, now, 'ar'), 'منذ 5 د');
  assert.equal(formatOrderTime(now - 2 * 3600_000, now, 'ar'), 'منذ 2 س');
  assert.equal(formatOrderTime(now - 3 * 86400_000, now, 'ar'), 'منذ 3 ي');
});

test('filterVisibleProducts, toggleProductVisibilityInList, and updateProductInList control customer catalog visibility immutably', () => {
  const catalog = [
    { id: 'p1', name: 'Anafen', price: 'AED 45.00', hidden: false },
    { id: 'p2', name: 'Respira', price: 'AED 54.00', hidden: true },
  ];

  const visible = filterVisibleProducts(catalog);
  assert.deepEqual(visible.map((p) => p.id), ['p1']);

  const toggled = toggleProductVisibilityInList(catalog, 'p1');
  assert.equal(toggled[0].hidden, true);
  assert.equal(catalog[0].hidden, false);

  const edited = updateProductInList(catalog, 'p2', { name: 'Respira Pro', price: 'AED 59.00', hidden: false });
  assert.equal(edited[1].name, 'Respira Pro');
  assert.equal(edited[1].price, 'AED 59.00');
  assert.equal(edited[1].hidden, false);
  assert.equal(catalog[1].name, 'Respira');
});

test('setOrderStatusInList updates exact order status safely', () => {
  const orders = [
    { id: 'o1', name: 'Anafen', status: 'Pending' },
    { id: 'o2', name: 'Respira', status: 'Confirmed' },
  ];
  const updated = setOrderStatusInList(orders, 'o1', 'Delivered');
  assert.equal(updated[0].status, 'Delivered');
  assert.equal(updated[1].status, 'Confirmed');
  assert.equal(orders[0].status, 'Pending');

  const fallback = setOrderStatusInList(orders, 'o2', 'InvalidStatus');
  assert.equal(fallback[1].status, 'Pending');
});

test('normalizeStoreSettings provides safe customer-view defaults and preserves partial overrides', () => {
  const defaults = normalizeStoreSettings(null);
  assert.equal(defaults.visibility.showHero, true);
  assert.equal(defaults.visibility.showAnnouncement, false);
  assert.equal(defaults.visibility.allowCustomerStatusToggle, false);

  const partial = normalizeStoreSettings({
    visibility: { showHero: false, allowCustomerStatusToggle: true },
    branding: { brandEn: 'Al Noor Pharmacy' },
  });
  assert.equal(partial.visibility.showHero, false);
  assert.equal(partial.visibility.allowCustomerStatusToggle, true);
  assert.equal(partial.visibility.showRecentOrders, true);
  assert.equal(partial.branding.brandEn, 'Al Noor Pharmacy');
  assert.ok(partial.branding.announcementEn.length > 0);
});

test('computeStoreAnalytics summarizes KPI counts, estimated AED revenue, and category breakdown', () => {
  const products = [
    { id: 'p1', category: 'Pain Relief', price: 'AED 45.00', hidden: false },
    { id: 'p2', category: 'Pain Relief', price: 'AED 55.00', hidden: true },
    { id: 'p3', category: 'Diagnostics', price: 'AED 125.00', hidden: false },
  ];
  const orders = [
    { id: 'p1', category: 'Pain Relief', price: 'AED 45.00', status: 'Pending' },
    { id: 'p3', category: 'Diagnostics', price: 'AED 125.00', status: 'Delivered' },
  ];

  const stats = computeStoreAnalytics(products, orders);
  assert.equal(stats.totalProducts, 3);
  assert.equal(stats.activeProducts, 2);
  assert.equal(stats.hiddenProducts, 1);
  assert.equal(stats.totalOrders, 2);
  assert.equal(stats.pendingCount, 1);
  assert.equal(stats.confirmedCount, 0);
  assert.equal(stats.deliveredCount, 1);
  assert.equal(stats.estimatedRevenueAed, 170);
  assert.equal(Math.round(stats.avgPriceAed), 75);

  const painCat = stats.categoryBreakdown.find((c) => c.category === 'Pain Relief');
  assert.equal(painCat.total, 2);
  assert.equal(painCat.visible, 1);
  assert.equal(painCat.minPrice, 45);
  assert.equal(painCat.maxPrice, 55);
  assert.equal(painCat.orders, 1);
});

test('slugifyBlogTitle creates clean Google-friendly slugs and deduplicates collisions', () => {
  assert.equal(
    slugifyBlogTitle('Best Cough Syrup in Dubai (2026) — Fast Relief!'),
    'best-cough-syrup-in-dubai-2026-fast-relief',
  );
  assert.equal(
    slugifyBlogTitle('Vitamin D Guide', ['vitamin-d-guide']),
    'vitamin-d-guide-2',
  );
  assert.equal(
    slugifyBlogTitle('Vitamin D Guide', ['vitamin-d-guide', 'vitamin-d-guide-2']),
    'vitamin-d-guide-3',
  );
  // Editing an existing post ignores its own current slug
  assert.equal(
    slugifyBlogTitle('Vitamin D Guide', ['vitamin-d-guide'], 'vitamin-d-guide'),
    'vitamin-d-guide',
  );
  assert.equal(slugifyBlogTitle('!!!'), 'health-guide');
});

test('estimateReadingTime and validateBlogPostForm validate article inputs safely', () => {
  assert.equal(estimateReadingTime('short post'), 1);
  const longText = new Array(400).fill('medicine').join(' ');
  assert.equal(estimateReadingTime(longText), 3);

  const invalid = validateBlogPostForm({ title: 'Hi', content: 'Too short' });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.title);
  assert.ok(invalid.errors.content);

  const valid = validateBlogPostForm({
    title: 'Dubai Dust Allergy Relief Guide',
    content: 'Antihistamines help relieve sneezing, nasal congestion, and itchy eyes during Dubai dust storms.',
  });
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.errors, {});
});

test('filterPublishedBlogs, buildBlogSchemaGraph, and generateSitemapXml produce valid Google SEO output', () => {
  const posts = [
    {
      id: 'b1',
      slug: 'dubai-allergy-guide',
      title: 'Dubai Allergy Relief Guide',
      metaDescription: 'Fast non-drowsy allergy relief available in Dubai.',
      content: 'Use once-daily antihistamines for seasonal dust relief.',
      keywords: 'dubai allergy, antihistamine uae',
      category: 'Allergy Care',
      author: 'CareVault Pharmacist',
      coverImage: '/src/assets/images/med_allergy.jpg',
      publishedAt: '2026-05-01',
      published: true,
    },
    {
      id: 'b2',
      slug: 'internal-draft',
      title: 'Unpublished Draft',
      content: 'This draft should never appear in Google schema or sitemap.',
      publishedAt: '2026-05-02',
      published: false,
    },
  ];

  const published = filterPublishedBlogs(posts);
  assert.deepEqual(published.map((p) => p.slug), ['dubai-allergy-guide']);

  // Homepage graph includes Pharmacy + Blog with only published BlogPosting entries
  const homeSchema = buildBlogSchemaGraph(posts, 'https://carevault.ae/', 'CareVault Pharmacy');
  assert.equal(homeSchema['@context'], 'https://schema.org');
  assert.equal(homeSchema['@graph'].length, 2);
  assert.equal(homeSchema['@graph'][0]['@type'], 'Pharmacy');
  assert.equal(homeSchema['@graph'][1]['@type'], 'Blog');
  assert.equal(homeSchema['@graph'][1].blogPost.length, 1);
  assert.equal(
    homeSchema['@graph'][1].blogPost[0].image,
    'https://carevault.ae/src/assets/images/med_allergy.jpg',
  );

  // Active post schema focuses directly on BlogPosting
  const postSchema = buildBlogSchemaGraph(posts, 'https://carevault.ae', 'CareVault Pharmacy', posts[0]);
  assert.equal(postSchema['@type'], 'BlogPosting');
  assert.equal(postSchema.headline, 'Dubai Allergy Relief Guide');
  assert.equal(postSchema.url, 'https://carevault.ae/?blog=dubai-allergy-guide');

  // Sitemap XML includes homepage + published blog URL, excludes draft
  const xml = generateSitemapXml(posts, 'https://carevault.ae/');
  assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>'));
  assert.ok(xml.includes('<loc>https://carevault.ae/</loc>'));
  assert.ok(xml.includes('<loc>https://carevault.ae/?blog=dubai-allergy-guide</loc>'));
  assert.ok(!xml.includes('internal-draft'));

  // Customer view default includes showBlog: true
  assert.equal(normalizeStoreSettings(null).visibility.showBlog, true);
});

test('index.html and client files contain zero hardcoded admin passwords, secret search triggers, or plaintext password storage keys', () => {
  assert.ok(!htmlContent.includes('ADMIN_SEARCH_CODE'), 'Hardcoded ADMIN_SEARCH_CODE must not exist in client HTML');
  assert.ok(!htmlContent.includes('ADMIN_SEARCH_TRIGGER'), 'Hardcoded ADMIN_SEARCH_TRIGGER must not exist in client HTML');
  assert.ok(!htmlContent.includes('ADMIN_PASSCODE'), 'Hardcoded ADMIN_PASSCODE must not exist in client HTML');
  assert.ok(!htmlContent.includes('ADMIN_PASSWORD'), 'Hardcoded ADMIN_PASSWORD must not exist in client HTML');
  assert.ok(!htmlContent.includes('admin88@#99@#'), 'Literal secret search code must not exist in client HTML');
  assert.ok(!htmlContent.includes('@@Medic223344##'), 'Literal admin passcode must not exist in client HTML');
  assert.ok(!htmlContent.includes("STORAGE_KEYS.ADMIN_PASS"), 'Admin password must not be stored in localStorage');
});

test('sanitizeMediaUrl blocks unsafe schemes and normalizeStoreSettings prevents search lockout', () => {
  assert.equal(sanitizeMediaUrl('/src/assets/images/med.jpg'), '/src/assets/images/med.jpg');
  assert.equal(sanitizeMediaUrl('https://cdn.example.com/photo.jpg'), 'https://cdn.example.com/photo.jpg');
  assert.equal(
    sanitizeMediaUrl('data:image/jpeg;base64,/9j/4AAQSkZJRg=='),
    'data:image/jpeg;base64,/9j/4AAQSkZJRg==',
  );
  assert.equal(sanitizeMediaUrl('javascript:alert(1)'), '');
  assert.equal(sanitizeMediaUrl('data:text/html,<script>alert(1)</script>'), '');
  assert.equal(sanitizeMediaUrl('data:image/svg+xml;base64,PHN2Zz4='), '');
  assert.equal(sanitizeMediaUrl('//evil.example/img.png'), '');

  // Even if persisted settings attempted to hide search, showSearch stays true to prevent Admin lockout
  assert.equal(normalizeStoreSettings({ visibility: { showSearch: false } }).visibility.showSearch, true);
});



