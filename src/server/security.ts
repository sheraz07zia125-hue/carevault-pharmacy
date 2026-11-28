import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const ADMIN_SESSION_COOKIE_NAME = 'carevault_admin_session';
const SCRYPT_KEYLEN = 64;
const MAX_JSON_DEPTH = 12;
const MAX_MEDIA_DATA_URL_LENGTH = 350_000;

export interface SessionPayload {
  sub: 'admin';
  iat: number;
  exp: number;
  jti: string;
}

export interface SessionVerificationResult {
  valid: boolean;
  payload?: SessionPayload;
  reason?: string;
}

export interface RateLimitCheck {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
}

export interface RateLimiter {
  check(key: string, now?: number): RateLimitCheck;
  record(key: string, now?: number): RateLimitCheck;
  reset(key: string): void;
}

/**
 * Hashes a password or secret trigger code using scrypt with a random 16-byte salt.
 */
export function hashSecret(plain: string): string {
  const normalized = String(plain ?? '').trim();
  if (!normalized) {
    throw new Error('Secret value cannot be empty.');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalized, salt, SCRYPT_KEYLEN).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

/**
 * Verifies a plaintext candidate against a stored scrypt hash using constant-time comparison.
 */
export function verifySecret(candidate: string, storedHash: string): boolean {
  const rawCandidate = String(candidate ?? '').trim();
  const rawStored = String(storedHash ?? '');
  if (!rawCandidate || !rawStored) return false;

  const parts = rawStored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;

  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex || expectedHex.length !== SCRYPT_KEYLEN * 2) return false;

  try {
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    const actualBuf = crypto.scryptSync(rawCandidate, salt, SCRYPT_KEYLEN);
    if (expectedBuf.length !== actualBuf.length) return false;
    return crypto.timingSafeEqual(expectedBuf, actualBuf);
  } catch {
    return false;
  }
}

function toBase64Url(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(input: string): Buffer {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

/**
 * Creates an HMAC-SHA256 signed session token with a unique ID and expiration timestamp.
 */
export function createSessionToken(
  signingKey: Buffer,
  ttlMs: number = SESSION_TTL_MS,
  now: number = Date.now(),
): { token: string; payload: SessionPayload } {
  const payload: SessionPayload = {
    sub: 'admin',
    iat: now,
    exp: now + ttlMs,
    jti: crypto.randomBytes(16).toString('hex'),
  };
  const encodedPayload = toBase64Url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', signingKey).update(encodedPayload).digest();
  const encodedSig = toBase64Url(sig);
  return {
    token: `${encodedPayload}.${encodedSig}`,
    payload,
  };
}

/**
 * Verifies an HMAC-SHA256 signed session token, checking signature, expiration, and revocation list.
 */
export function verifySessionToken(
  token: string,
  signingKey: Buffer,
  revokedIds?: Set<string>,
  now: number = Date.now(),
): SessionVerificationResult {
  const raw = String(token || '').trim();
  if (!raw || raw.length > 2048) {
    return { valid: false, reason: 'missing_token' };
  }
  const parts = raw.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: 'malformed_token' };
  }

  const [encodedPayload, encodedSig] = parts;
  const expectedSig = crypto.createHmac('sha256', signingKey).update(encodedPayload).digest();

  let actualSig: Buffer;
  try {
    actualSig = fromBase64Url(encodedSig);
  } catch {
    return { valid: false, reason: 'invalid_signature' };
  }

  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return { valid: false, reason: 'invalid_signature' };
  }

  try {
    const parsed = JSON.parse(fromBase64Url(encodedPayload).toString('utf8')) as Partial<SessionPayload>;
    if (
      parsed.sub !== 'admin' ||
      typeof parsed.iat !== 'number' ||
      typeof parsed.exp !== 'number' ||
      typeof parsed.jti !== 'string' ||
      !parsed.jti
    ) {
      return { valid: false, reason: 'invalid_payload' };
    }
    if (parsed.exp <= now) {
      return { valid: false, reason: 'token_expired' };
    }
    if (revokedIds && revokedIds.has(parsed.jti)) {
      return { valid: false, reason: 'token_revoked' };
    }
    return {
      valid: true,
      payload: parsed as SessionPayload,
    };
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }
}

export function extractBearerToken(authorizationHeader: string | undefined): string {
  if (typeof authorizationHeader !== 'string') return '';
  const match = authorizationHeader.match(/^Bearer\s+([A-Za-z0-9._-]+)$/);
  return match ? match[1] : '';
}

/**
 * Extracts a signed session token from the HTTP Cookie header safely.
 */
export function extractCookieToken(
  cookieHeader: string | undefined,
  cookieName: string = ADMIN_SESSION_COOKIE_NAME,
): string {
  if (typeof cookieHeader !== 'string' || !cookieHeader) return '';
  const pairs = cookieHeader.split(';');
  for (const part of pairs) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key !== cookieName) continue;
    const val = part.slice(idx + 1).trim();
    if (/^[A-Za-z0-9._-]+$/.test(val) && val.length <= 2048) {
      return val;
    }
  }
  return '';
}

/**
 * Builds an iframe-compatible HttpOnly Set-Cookie header for admin sessions.
 */
export function buildSessionCookieHeader(
  token: string,
  ttlMs: number = SESSION_TTL_MS,
  cookieName: string = ADMIN_SESSION_COOKIE_NAME,
): string {
  const maxAgeSec = Math.max(60, Math.floor(ttlMs / 1000));
  return `${cookieName}=${token}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${maxAgeSec}`;
}

/**
 * Builds an expired Set-Cookie header that clears the admin session cookie.
 */
export function buildClearSessionCookieHeader(
  cookieName: string = ADMIN_SESSION_COOKIE_NAME,
): string {
  return `${cookieName}=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0`;
}

/**
 * Enforces CSRF protection for mutating requests:
 * - Whenever Origin is present, it must match Host / X-Forwarded-Host.
 * - For cookie-authenticated mutations where Origin is absent, requires X-Requested-With: CareVault-Admin.
 */
export function isValidCsrfProtection(
  headers: {
    origin?: string;
    host?: string;
    forwardedHost?: string;
    requestedWith?: string;
  },
  usesCookieAuth: boolean,
): boolean {
  if (headers.origin) {
    return isSameOriginRequest(headers.origin, headers.host, headers.forwardedHost);
  }
  if (usesCookieAuth) {
    return String(headers.requestedWith || '').trim() === 'CareVault-Admin';
  }
  return true;
}

export interface PersistedCredentials {
  passwordHash: string;
  searchTriggerHash: string | null;
  updatedAt: string;
}

function isValidScryptHash(val: unknown): val is string {
  if (typeof val !== 'string') return false;
  const parts = val.split('$');
  return parts.length === 3 && parts[0] === 'scrypt' && parts[1].length >= 16 && parts[2].length === SCRYPT_KEYLEN * 2;
}

/**
 * Loads persisted salted scrypt admin credential hashes from a confined server-side file.
 */
export function loadPersistedCredentials(
  filePath: string,
  allowedBaseDir?: string,
): PersistedCredentials | null {
  try {
    const resolved = path.resolve(filePath);
    if (allowedBaseDir) {
      const base = path.resolve(allowedBaseDir);
      if (!resolved.startsWith(base + path.sep)) return null;
    }
    if (!fs.existsSync(resolved)) return null;
    const raw = fs.readFileSync(resolved, 'utf8');
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || !isValidScryptHash(parsed.passwordHash)) {
      return null;
    }
    const triggerHash = isValidScryptHash(parsed.searchTriggerHash)
      ? parsed.searchTriggerHash
      : isValidScryptHash(parsed.searchCodeHash)
        ? (parsed.searchCodeHash as string)
        : null;
    return {
      passwordHash: parsed.passwordHash,
      searchTriggerHash: triggerHash,
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

/**
 * Atomically persists ONLY salted scrypt credential hashes (never plaintext) with owner-only permissions.
 */
export function savePersistedCredentials(
  filePath: string,
  creds: PersistedCredentials,
  allowedBaseDir?: string,
): boolean {
  if (!isValidScryptHash(creds.passwordHash)) return false;
  if (creds.searchTriggerHash !== null && !isValidScryptHash(creds.searchTriggerHash)) return false;
  try {
    const resolved = path.resolve(filePath);
    if (allowedBaseDir) {
      const base = path.resolve(allowedBaseDir);
      if (!resolved.startsWith(base + path.sep)) return false;
    }
    const dir = path.dirname(resolved);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpFile = `${resolved}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const payload = JSON.stringify(
      {
        passwordHash: creds.passwordHash,
        searchTriggerHash: creds.searchTriggerHash,
        updatedAt: creds.updatedAt || new Date().toISOString(),
      },
      null,
      2,
    );
    fs.writeFileSync(tmpFile, payload, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpFile, resolved);
    return true;
  } catch {
    return false;
  }
}

/**
 * Sliding-window in-memory rate limiter keyed by client IP.
 */
export function createRateLimiter(options: {
  windowMs: number;
  maxAttempts: number;
  maxEntries?: number;
}): RateLimiter {
  const windowMs = Math.max(1000, options.windowMs);
  const maxAttempts = Math.max(1, options.maxAttempts);
  const maxEntries = options.maxEntries ?? 10_000;
  const buckets = new Map<string, number[]>();

  function prune(key: string, now: number): number[] {
    const cutoff = now - windowMs;
    const existing = buckets.get(key) || [];
    const active = existing.filter((ts) => ts > cutoff);
    if (active.length === 0) {
      buckets.delete(key);
    } else {
      buckets.set(key, active);
    }
    return active;
  }

  function evictIfNeeded(): void {
    if (buckets.size <= maxEntries) return;
    const firstKey = buckets.keys().next().value;
    if (firstKey !== undefined) {
      buckets.delete(firstKey);
    }
  }

  function buildResult(active: number[], now: number): RateLimitCheck {
    const allowed = active.length < maxAttempts;
    const remaining = Math.max(0, maxAttempts - active.length);
    const oldest = active[0];
    const retryAfterSec =
      !allowed && typeof oldest === 'number'
        ? Math.max(1, Math.ceil((oldest + windowMs - now) / 1000))
        : 0;
    return { allowed, remaining, retryAfterSec };
  }

  return {
    check(key: string, now: number = Date.now()): RateLimitCheck {
      const safeKey = String(key || 'unknown').slice(0, 128);
      const active = prune(safeKey, now);
      return buildResult(active, now);
    },
    record(key: string, now: number = Date.now()): RateLimitCheck {
      const safeKey = String(key || 'unknown').slice(0, 128);
      const active = prune(safeKey, now);
      active.push(now);
      buckets.set(safeKey, active);
      evictIfNeeded();
      return buildResult(active, now);
    },
    reset(key: string): void {
      buckets.delete(String(key || 'unknown').slice(0, 128));
    },
  };
}

/**
 * Recursively strips prototype-pollution keys (__proto__, constructor, prototype) from untrusted JSON.
 */
export function stripDangerousKeys<T>(input: T, depth: number = 0): T {
  if (depth > MAX_JSON_DEPTH || input === null || typeof input !== 'object') {
    return input;
  }
  if (Array.isArray(input)) {
    return input.map((item) => stripDangerousKeys(item, depth + 1)) as unknown as T;
  }
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(input as Record<string, unknown>)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      continue;
    }
    clean[key] = stripDangerousKeys((input as Record<string, unknown>)[key], depth + 1);
  }
  return clean as T;
}

export function sanitizeText(value: unknown, maxLen: number = 500): string {
  return String(value ?? '')
    .replace(/\u0000/g, '')
    .trim()
    .slice(0, maxLen);
}

/**
 * Allows only safe relative paths (/...), http(s) URLs, or base64 raster data images.
 * Blocks javascript:, vbscript:, data:text/html, data:image/svg+xml, and protocol-relative // URLs.
 */
export function sanitizeMediaUrl(url: unknown): string {
  const raw = String(url ?? '').trim();
  if (!raw || raw.length > MAX_MEDIA_DATA_URL_LENGTH) return '';
  if (/^\/(?!\/)/.test(raw)) return raw.slice(0, 500);
  if (/^https?:\/\//i.test(raw)) return raw.slice(0, 1000);
  if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[a-z0-9+/=]+$/i.test(raw)) {
    return raw;
  }
  return '';
}

export function sanitizePhoneNumber(raw: unknown): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return '';
  let digits = trimmed.replace(/\D/g, '');
  if (trimmed.startsWith('00') && digits.startsWith('00') && digits.length > 4) {
    digits = digits.slice(2);
  }
  return digits.slice(0, 15);
}

export function escapeJsonLd(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');
}

/**
 * Verifies same-origin for mutating requests when a browser Origin header is present.
 */
export function isSameOriginRequest(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  forwardedHostHeader?: string | undefined,
): boolean {
  if (!originHeader) return true;
  const expectedHost = String(forwardedHostHeader || hostHeader || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (!expectedHost) return false;
  try {
    const parsed = new URL(originHeader);
    return parsed.host.toLowerCase() === expectedHost;
  } catch {
    return false;
  }
}

export function normalizeOrderStatus(status: unknown): 'Pending' | 'Confirmed' | 'Delivered' {
  if (status === 'Confirmed' || status === 'Delivered') return status;
  return 'Pending';
}

export interface ProductRecord {
  id: string;
  name: string;
  nameAr: string;
  category: string;
  price: string;
  imageUrl: string;
  description: string;
  descriptionAr: string;
  hidden: boolean;
}

export interface BlogRecord {
  id: string;
  slug: string;
  title: string;
  titleAr: string;
  category: string;
  author: string;
  metaDescription: string;
  keywords: string;
  coverImage: string;
  content: string;
  contentAr: string;
  linkedProductId: string;
  published: boolean;
  publishedAt: string;
}

export interface OrderRecord {
  id: string;
  name: string;
  nameAr: string;
  category: string;
  price: string;
  imageUrl: string;
  orderedAt: number;
  status: 'Pending' | 'Confirmed' | 'Delivered';
}

export interface StoreSettingsRecord {
  visibility: {
    showAnnouncement: boolean;
    showHero: boolean;
    showValueStrip: boolean;
    showSearch: boolean;
    showCategories: boolean;
    showPriceFilter: boolean;
    showSortDropdown: boolean;
    showRecentOrders: boolean;
    showOrderStatusToCustomer: boolean;
    allowCustomerStatusToggle: boolean;
    showBlog: boolean;
    showHowItWorks: boolean;
    showLanguageSwitcher: boolean;
    includePhotoInWhatsApp: boolean;
  };
  branding: {
    brandEn: string;
    brandAr: string;
    heroTitleEn: string;
    heroTitleAr: string;
    announcementEn: string;
    announcementAr: string;
  };
}

export const DEFAULT_STORE_SETTINGS: StoreSettingsRecord = {
  visibility: {
    showAnnouncement: false,
    showHero: true,
    showValueStrip: true,
    showSearch: true,
    showCategories: true,
    showPriceFilter: true,
    showSortDropdown: true,
    showRecentOrders: true,
    showOrderStatusToCustomer: true,
    allowCustomerStatusToggle: false,
    showBlog: true,
    showHowItWorks: true,
    showLanguageSwitcher: true,
    includePhotoInWhatsApp: true,
  },
  branding: {
    brandEn: '',
    brandAr: '',
    heroTitleEn: '',
    heroTitleAr: '',
    announcementEn: 'Same-day Dubai courier delivery on WhatsApp orders before 8:00 PM',
    announcementAr: 'توصيل سريع في نفس اليوم داخل دبي للطلبات قبل الساعة 8 مساءً',
  },
};

export function sanitizeStoreSettings(raw: unknown): StoreSettingsRecord {
  const input = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const visIn =
    input.visibility && typeof input.visibility === 'object'
      ? (input.visibility as Record<string, unknown>)
      : {};
  const brandIn =
    input.branding && typeof input.branding === 'object'
      ? (input.branding as Record<string, unknown>)
      : {};

  const visibility = { ...DEFAULT_STORE_SETTINGS.visibility };
  for (const key of Object.keys(visibility) as Array<keyof StoreSettingsRecord['visibility']>) {
    if (typeof visIn[key] === 'boolean') {
      visibility[key] = visIn[key] as boolean;
    }
  }
  // Always keep Search enabled so the hidden Admin search code cannot be locked out
  visibility.showSearch = true;

  return {
    visibility,
    branding: {
      brandEn: sanitizeText(brandIn.brandEn, 120),
      brandAr: sanitizeText(brandIn.brandAr, 120),
      heroTitleEn: sanitizeText(brandIn.heroTitleEn, 200),
      heroTitleAr: sanitizeText(brandIn.heroTitleAr, 200),
      announcementEn:
        typeof brandIn.announcementEn === 'string'
          ? sanitizeText(brandIn.announcementEn, 240)
          : DEFAULT_STORE_SETTINGS.branding.announcementEn,
      announcementAr:
        typeof brandIn.announcementAr === 'string'
          ? sanitizeText(brandIn.announcementAr, 240)
          : DEFAULT_STORE_SETTINGS.branding.announcementAr,
    },
  };
}

export function sanitizeProductsPayload(raw: unknown): ProductRecord[] | null {
  if (!Array.isArray(raw) || raw.length > 500) return null;
  const result: ProductRecord[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const name = sanitizeText(obj.name, 140);
    const price = sanitizeText(obj.price, 40);
    const category = sanitizeText(obj.category, 80);
    const description = sanitizeText(obj.description, 1000);
    if (!name || !price || !category) continue;
    const id = sanitizeText(obj.id, 80) || `med-${crypto.randomBytes(6).toString('hex')}`;
    result.push({
      id,
      name,
      nameAr: sanitizeText(obj.nameAr, 140),
      category,
      price,
      imageUrl: sanitizeMediaUrl(obj.imageUrl),
      description,
      descriptionAr: sanitizeText(obj.descriptionAr, 1000),
      hidden: Boolean(obj.hidden),
    });
  }
  return result;
}

export function sanitizeBlogsPayload(raw: unknown): BlogRecord[] | null {
  if (!Array.isArray(raw) || raw.length > 200) return null;
  const result: BlogRecord[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const title = sanitizeText(obj.title, 200);
    const content = sanitizeText(obj.content, 25_000);
    if (!title || !content) continue;
    const rawSlug = sanitizeText(obj.slug, 120)
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '');
    const id = sanitizeText(obj.id, 80) || `blog-${crypto.randomBytes(6).toString('hex')}`;
    const publishedAtRaw = sanitizeText(obj.publishedAt, 20);
    const publishedAt = /^\d{4}-\d{2}-\d{2}$/.test(publishedAtRaw)
      ? publishedAtRaw
      : new Date().toISOString().slice(0, 10);

    result.push({
      id,
      slug: rawSlug || 'health-guide',
      title,
      titleAr: sanitizeText(obj.titleAr, 200),
      category: sanitizeText(obj.category, 80) || 'Dubai Health Guides',
      author: sanitizeText(obj.author, 100) || 'CareVault Clinical Desk',
      metaDescription: sanitizeText(obj.metaDescription, 320),
      keywords: sanitizeText(obj.keywords, 300),
      coverImage: sanitizeMediaUrl(obj.coverImage),
      content,
      contentAr: sanitizeText(obj.contentAr, 25_000),
      linkedProductId: sanitizeText(obj.linkedProductId, 80),
      published: obj.published !== false,
      publishedAt,
    });
  }
  return result;
}

export function sanitizeOrdersPayload(raw: unknown): OrderRecord[] | null {
  if (!Array.isArray(raw) || raw.length > 200) return null;
  const result: OrderRecord[] = [];
  for (const item of raw.slice(0, 50)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const id = sanitizeText(obj.id, 80);
    const name = sanitizeText(obj.name, 140);
    if (!id || !name) continue;
    const orderedAt =
      typeof obj.orderedAt === 'number' && Number.isFinite(obj.orderedAt) && obj.orderedAt > 0
        ? obj.orderedAt
        : Date.now();
    result.push({
      id,
      name,
      nameAr: sanitizeText(obj.nameAr, 140),
      category: sanitizeText(obj.category, 80) || 'General',
      price: sanitizeText(obj.price, 40) || 'AED 0.00',
      imageUrl: sanitizeMediaUrl(obj.imageUrl),
      orderedAt,
      status: normalizeOrderStatus(obj.status),
    });
  }
  return result;
}

export function generateSitemapXml(blogs: BlogRecord[], baseUrl: string): string {
  const cleanBase = String(baseUrl || 'https://carevault.ae').replace(/\/+$/, '');
  const today = new Date().toISOString().slice(0, 10);
  const xmlEsc = (val: string): string =>
    String(val || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;');

  const urls: string[] = [
    `  <url>\n    <loc>${xmlEsc(cleanBase)}/</loc>\n    <lastmod>${today}</lastmod>\n    <changefreq>daily</changefreq>\n    <priority>1.0</priority>\n  </url>`,
  ];

  for (const post of blogs) {
    if (!post || post.published === false) continue;
    const loc = `${cleanBase}/?blog=${encodeURIComponent(post.slug)}`;
    const lastmod = post.publishedAt || today;
    urls.push(
      `  <url>\n    <loc>${xmlEsc(loc)}</loc>\n    <lastmod>${xmlEsc(lastmod)}</lastmod>\n    <changefreq>weekly</changefreq>\n    <priority>0.8</priority>\n  </url>`,
    );
  }

  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>`;
}

export interface ParsedImageUpload {
  ok: boolean;
  mimeType?: 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif';
  ext?: 'jpg' | 'png' | 'webp' | 'gif';
  buffer?: Buffer;
  error?: string;
}

const MAX_UPLOAD_IMAGE_BYTES = 900_000; // ~900 KB after client compression

function matchesImageMagicBytes(
  buf: Buffer,
  mime: 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif',
): boolean {
  if (buf.length < 12) return false;
  if (mime === 'image/jpeg') {
    return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  }
  if (mime === 'image/png') {
    return (
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    );
  }
  if (mime === 'image/gif') {
    const header = buf.subarray(0, 6).toString('ascii');
    return header === 'GIF87a' || header === 'GIF89a';
  }
  if (mime === 'image/webp') {
    return (
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }
  return false;
}

/**
 * Validates and decodes a base64 raster image data URL, verifying both MIME type and binary magic bytes.
 * Strictly rejects SVG, HTML, scripts, and spoofed payloads.
 */
export function parseSafeImageDataUrl(dataUrl: unknown): ParsedImageUpload {
  const raw = String(dataUrl ?? '').trim();
  const match = raw.match(/^data:(image\/(?:jpeg|jpg|png|webp|gif));base64,([A-Za-z0-9+/=]+)$/i);
  if (!match) {
    return {
      ok: false,
      error: 'Only JPG, PNG, WebP, or GIF images are allowed.',
    };
  }

  const rawMime = match[1].toLowerCase();
  const mimeType: 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif' =
    rawMime === 'image/jpg'
      ? 'image/jpeg'
      : (rawMime as 'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif');
  const extMap: Record<'image/jpeg' | 'image/png' | 'image/webp' | 'image/gif', 'jpg' | 'png' | 'webp' | 'gif'> = {
    'image/jpeg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp',
    'image/gif': 'gif',
  };

  let buffer: Buffer;
  try {
    buffer = Buffer.from(match[2], 'base64');
  } catch {
    return { ok: false, error: 'Invalid base64 image payload.' };
  }

  if (buffer.length === 0 || buffer.length > MAX_UPLOAD_IMAGE_BYTES) {
    return { ok: false, error: 'Image size must be under 900 KB.' };
  }

  if (!matchesImageMagicBytes(buffer, mimeType)) {
    return { ok: false, error: 'Image file signature does not match its declared format.' };
  }

  return {
    ok: true,
    mimeType,
    ext: extMap[mimeType],
    buffer,
  };
}

