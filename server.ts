import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import {
  SESSION_TTL_MS,
  buildClearSessionCookieHeader,
  buildSessionCookieHeader,
  createRateLimiter,
  createSessionToken,
  extractBearerToken,
  extractCookieToken,
  generateSitemapXml,
  hashSecret,
  isSameOriginRequest,
  isValidCsrfProtection,
  loadPersistedCredentials,
  parseSafeImageDataUrl,
  sanitizeBlogsPayload,
  sanitizeOrdersPayload,
  sanitizePhoneNumber,
  sanitizeProductsPayload,
  sanitizeStoreSettings,
  sanitizeText,
  savePersistedCredentials,
  stripDangerousKeys,
  verifySecret,
  verifySessionToken,
} from './src/server/security.ts';
import { createInitialStoreState, type ServerStoreState } from './src/server/defaultStoreData.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Ephemeral HMAC signing key (uses env SESSION_SECRET if provided, otherwise strong runtime random bytes)
const SESSION_SIGNING_KEY: Buffer =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 32
    ? crypto.createHash('sha256').update(process.env.SESSION_SECRET.trim()).digest()
    : crypto.randomBytes(32);

interface CredentialVault {
  passwordHash: string | null;
  searchCodeHash: string | null;
  envManaged: boolean;
  bootstrapLocked: boolean;
}

export interface ServerAppOptions {
  credentialsPath?: string;
  disableVite?: boolean;
}

function initCredentialVault(credentialsPath: string, allowedBaseDir?: string): CredentialVault {
  const envPass = String(process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSCODE || '').trim();
  const envSearch = String(
    process.env.ADMIN_SEARCH_TRIGGER || process.env.ADMIN_SEARCH_CODE || '',
  ).trim();
  const persisted = loadPersistedCredentials(credentialsPath, allowedBaseDir);

  if (envPass.length > 0) {
    return {
      passwordHash: hashSecret(envPass),
      searchCodeHash:
        envSearch.length > 0
          ? hashSecret(envSearch)
          : persisted?.searchTriggerHash || null,
      envManaged: true,
      bootstrapLocked: true,
    };
  }

  if (persisted) {
    return {
      passwordHash: persisted.passwordHash,
      searchCodeHash:
        envSearch.length > 0 ? hashSecret(envSearch) : persisted.searchTriggerHash,
      envManaged: false,
      bootstrapLocked: true,
    };
  }

  return {
    passwordHash: null,
    searchCodeHash: envSearch.length > 0 ? hashSecret(envSearch) : null,
    envManaged: false,
    bootstrapLocked: false,
  };
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return String(req.socket.remoteAddress || req.ip || 'unknown').slice(0, 64);
}

function buildCspHeader(): string {
  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://unpkg.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' https: http: data: blob:",
    "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');
}

function buildRequestOrigin(req: Request): string {
  const proto =
    String(req.headers['x-forwarded-proto'] || '')
      .split(',')[0]
      .trim() || (req.secure ? 'https' : 'http');
  const host =
    String(req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`)
      .split(',')[0]
      .trim();
  return `${proto}://${host}`;
}

export async function createServerApp(options: ServerAppOptions = {}): Promise<express.Express> {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  const credentialsPath =
    options.credentialsPath || path.resolve(__dirname, 'data', 'admin-credentials.json');
  const credentialsBaseDir = options.credentialsPath ? undefined : __dirname;

  const vault = initCredentialVault(credentialsPath, credentialsBaseDir);
  const revokedTokenIds = new Set<string>();
  const storeState: ServerStoreState = createInitialStoreState();
  const uploadedImages = new Map<string, { mimeType: string; buffer: Buffer }>();
  const uploadsDir = path.resolve(__dirname, 'public', 'uploads');
  const MAX_CACHED_UPLOADS = 100;

  const generalApiLimiter = createRateLimiter({ windowMs: 60_000, maxAttempts: 120 });
  const triggerLimiter = createRateLimiter({ windowMs: 15 * 60_000, maxAttempts: 30 });
  const loginFailureLimiter = createRateLimiter({ windowMs: 15 * 60_000, maxAttempts: 5 });

  // 1. Security response headers (iframe-safe for AI Studio preview)
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('Content-Security-Policy', buildCspHeader());
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  // 2. Strict JSON body size limit & prototype-pollution sanitizer
  app.use('/api', express.json({ limit: '1mb' }));
  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');

    const ip = getClientIp(req);
    const generalCheck = generalApiLimiter.record(ip);
    if (!generalCheck.allowed) {
      res.setHeader('Retry-After', String(generalCheck.retryAfterSec));
      res.status(429).json({
        error: 'Too many requests. Please wait a moment and try again.',
        retryAfterSec: generalCheck.retryAfterSec,
      });
      return;
    }

    // Block cross-site mutating requests via Origin check
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
      const host = typeof req.headers.host === 'string' ? req.headers.host : undefined;
      const forwardedHost =
        typeof req.headers['x-forwarded-host'] === 'string'
          ? req.headers['x-forwarded-host']
          : undefined;
      if (!isSameOriginRequest(origin, host, forwardedHost)) {
        res.status(403).json({ error: 'Cross-origin mutation request blocked.' });
        return;
      }
    }

    if (req.body && typeof req.body === 'object') {
      req.body = stripDangerousKeys(req.body);
    }
    next();
  });

  // Admin session verification middleware (HttpOnly cookie or Authorization: Bearer token)
  function requireAdminAuth(req: Request, res: Response, next: NextFunction): void {
    const cookieToken = extractCookieToken(req.headers.cookie);
    const bearerToken = extractBearerToken(req.headers.authorization);
    const usesCookieAuth = Boolean(cookieToken && !bearerToken);
    const token = bearerToken || cookieToken;

    const verification = verifySessionToken(token, SESSION_SIGNING_KEY, revokedTokenIds);
    if (!verification.valid || !verification.payload) {
      res.status(401).json({ error: 'Unauthorized. Valid admin session required.' });
      return;
    }

    // Extra CSRF verification for cookie-authenticated mutations
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      const csrfOk = isValidCsrfProtection(
        {
          origin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
          host: typeof req.headers.host === 'string' ? req.headers.host : undefined,
          forwardedHost:
            typeof req.headers['x-forwarded-host'] === 'string'
              ? req.headers['x-forwarded-host']
              : undefined,
          requestedWith:
            typeof req.headers['x-requested-with'] === 'string'
              ? req.headers['x-requested-with']
              : undefined,
        },
        usesCookieAuth,
      );
      if (!csrfOk) {
        res.status(403).json({ error: 'CSRF validation failed for authenticated mutation.' });
        return;
      }
    }

    (req as Request & { adminSessionJti?: string }).adminSessionJti = verification.payload.jti;
    next();
  }

  // =========================================================================
  // AUTH & SECURITY ROUTES
  // =========================================================================

  app.get('/api/admin/auth-status', (_req: Request, res: Response) => {
    res.json({
      configured: Boolean(vault.passwordHash),
      hasSearchCode: Boolean(vault.searchCodeHash),
      envManaged: vault.envManaged,
      bootstrapAvailable: !vault.bootstrapLocked && !vault.passwordHash,
    });
  });

  // Verify active HttpOnly session cookie / Bearer session
  app.get('/api/admin/session', requireAdminAuth, (_req: Request, res: Response) => {
    res.json({
      authenticated: true,
      envManaged: vault.envManaged,
    });
  });

  // One-time first-run setup when ADMIN_PASSWORD secret is not yet set in environment
  app.post('/api/admin/bootstrap', (req: Request, res: Response) => {
    if (vault.bootstrapLocked || vault.passwordHash) {
      res.status(403).json({ error: 'Admin security is already configured.' });
      return;
    }

    const searchCode = sanitizeText(req.body?.searchTrigger ?? req.body?.searchCode, 128);
    const password = sanitizeText(req.body?.password, 128);

    if (searchCode.length < 6) {
      res.status(400).json({ error: 'Secret search trigger must be at least 6 characters.' });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'Admin password must be at least 8 characters.' });
      return;
    }

    vault.searchCodeHash = hashSecret(searchCode);
    vault.passwordHash = hashSecret(password);
    vault.bootstrapLocked = true;

    savePersistedCredentials(
      credentialsPath,
      {
        passwordHash: vault.passwordHash,
        searchTriggerHash: vault.searchCodeHash,
        updatedAt: new Date().toISOString(),
      },
      credentialsBaseDir,
    );

    const { token } = createSessionToken(SESSION_SIGNING_KEY, SESSION_TTL_MS);
    res.setHeader('Set-Cookie', buildSessionCookieHeader(token, SESSION_TTL_MS));
    res.status(201).json({
      configured: true,
      authenticated: true,
      token,
      expiresInMs: SESSION_TTL_MS,
    });
  });

  // Server-side secret search trigger verification (rate-limited)
  app.post('/api/admin/check-trigger', (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const limit = triggerLimiter.record(ip);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      res.status(429).json({
        triggered: false,
        matched: false,
        error: 'Too many verification attempts. Please try again later.',
        retryAfterSec: limit.retryAfterSec,
      });
      return;
    }

    if (!vault.searchCodeHash) {
      res.json({ triggered: false, matched: false });
      return;
    }

    const query = sanitizeText(req.body?.query, 128);
    const triggered = query.length >= 6 && verifySecret(query, vault.searchCodeHash);
    if (triggered) {
      triggerLimiter.reset(ip);
    }
    res.json({ triggered, matched: triggered });
  });

  // Server-side admin password login with sliding-window lockout + HttpOnly cookie issuance
  app.post('/api/admin/login', (req: Request, res: Response) => {
    if (!vault.passwordHash) {
      res.status(409).json({
        error: 'Admin security has not been initialized yet. Complete first-run setup first.',
      });
      return;
    }

    const ip = getClientIp(req);
    const lockCheck = loginFailureLimiter.check(ip);
    if (!lockCheck.allowed) {
      res.setHeader('Retry-After', String(lockCheck.retryAfterSec));
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${lockCheck.retryAfterSec} seconds.`,
        retryAfterSec: lockCheck.retryAfterSec,
      });
      return;
    }

    const password = sanitizeText(req.body?.password, 128);
    if (!password || !verifySecret(password, vault.passwordHash)) {
      const afterFail = loginFailureLimiter.record(ip);
      if (!afterFail.allowed) {
        res.setHeader('Retry-After', String(afterFail.retryAfterSec));
        res.status(429).json({
          error: `Account temporarily locked due to failed attempts. Try again in ${afterFail.retryAfterSec} seconds.`,
          retryAfterSec: afterFail.retryAfterSec,
          remainingAttempts: 0,
        });
        return;
      }
      res.status(401).json({
        error: 'Incorrect password. Please try again.',
        remainingAttempts: afterFail.remaining,
      });
      return;
    }

    loginFailureLimiter.reset(ip);
    const { token } = createSessionToken(SESSION_SIGNING_KEY, SESSION_TTL_MS);
    res.setHeader('Set-Cookie', buildSessionCookieHeader(token, SESSION_TTL_MS));
    res.json({
      ok: true,
      authenticated: true,
      token,
      expiresInMs: SESSION_TTL_MS,
      envManaged: vault.envManaged,
    });
  });

  // Revoke active session and clear HttpOnly session cookie
  app.post('/api/admin/logout', (req: Request, res: Response) => {
    const tokens = [
      extractCookieToken(req.headers.cookie),
      extractBearerToken(req.headers.authorization),
    ].filter(Boolean);
    for (const token of tokens) {
      const verified = verifySessionToken(token, SESSION_SIGNING_KEY, revokedTokenIds);
      if (verified.valid && verified.payload) {
        revokedTokenIds.add(verified.payload.jti);
      }
    }
    res.setHeader('Set-Cookie', buildClearSessionCookieHeader());
    res.json({ ok: true });
  });

  // Authenticated credentials update (updates Secret Search Trigger, Admin Password, or both persistently)
  function handleUpdateCredentials(req: Request, res: Response): void {
    if (!vault.passwordHash) {
      res.status(409).json({ error: 'Admin password is not configured.' });
      return;
    }

    const currentPassword = sanitizeText(req.body?.currentPassword, 128);
    const newPassword = sanitizeText(req.body?.newPassword, 128);
    const newSearchTrigger = sanitizeText(
      req.body?.newSearchTrigger ?? req.body?.newSearchCode,
      128,
    );

    if (!currentPassword || !verifySecret(currentPassword, vault.passwordHash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }

    if (!newPassword && !newSearchTrigger) {
      res.status(400).json({
        error: 'Enter a new administrator password, a new secret search trigger, or both.',
      });
      return;
    }

    if (newPassword && newPassword.length < 8) {
      res.status(400).json({ error: 'New password must be at least 8 characters.' });
      return;
    }

    if (newSearchTrigger && newSearchTrigger.length < 6) {
      res.status(400).json({ error: 'New secret search trigger must be at least 6 characters.' });
      return;
    }

    if (newPassword) {
      vault.passwordHash = hashSecret(newPassword);
    }
    if (newSearchTrigger) {
      vault.searchCodeHash = hashSecret(newSearchTrigger);
    }

    const persisted = savePersistedCredentials(
      credentialsPath,
      {
        passwordHash: vault.passwordHash,
        searchTriggerHash: vault.searchCodeHash,
        updatedAt: new Date().toISOString(),
      },
      credentialsBaseDir,
    );

    // Rotate active session token & cookie immediately after credential change
    const prevJti = (req as Request & { adminSessionJti?: string }).adminSessionJti;
    if (prevJti) {
      revokedTokenIds.add(prevJti);
    }
    const { token } = createSessionToken(SESSION_SIGNING_KEY, SESSION_TTL_MS);
    res.setHeader('Set-Cookie', buildSessionCookieHeader(token, SESSION_TTL_MS));

    res.json({
      ok: true,
      updatedPassword: Boolean(newPassword),
      updatedSearchTrigger: Boolean(newSearchTrigger),
      persisted,
      token,
      expiresInMs: SESSION_TTL_MS,
      envManaged: vault.envManaged,
      note: vault.envManaged
        ? 'Credentials updated and active now. Also update ADMIN_PASSWORD / ADMIN_SEARCH_TRIGGER in Settings -> Secrets so restarts use the new values.'
        : 'Security credentials saved persistently on the backend with salted scrypt hashing.',
    });
  }

  app.post('/api/admin/credentials', requireAdminAuth, handleUpdateCredentials);
  app.post('/api/admin/change-password', requireAdminAuth, handleUpdateCredentials);

  // =========================================================================
  // PUBLIC STOREFRONT & PROTECTED ADMIN DATA ROUTES
  // =========================================================================

  // Public storefront state (strips hidden products & unpublished drafts)
  app.get('/api/store', (_req: Request, res: Response) => {
    res.json({
      whatsappNumber: storeState.whatsappNumber,
      storeSettings: storeState.storeSettings,
      products: storeState.products.filter((p) => !p.hidden),
      blogs: storeState.blogs.filter((b) => b.published !== false),
      recentOrders: storeState.recentOrders.slice(0, 20),
    });
  });

  // Public customer order click recording (strictly validates against known visible product)
  app.post('/api/orders', (req: Request, res: Response) => {
    const productId = sanitizeText(req.body?.productId, 80);
    if (!productId) {
      res.status(400).json({ error: 'Product ID is required.' });
      return;
    }
    const product = storeState.products.find((p) => p.id === productId && !p.hidden);
    if (!product) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }
    const entry = {
      id: product.id,
      name: product.name,
      nameAr: product.nameAr,
      category: product.category,
      price: product.price,
      imageUrl: product.imageUrl,
      orderedAt: Date.now(),
      status: 'Pending' as const,
    };
    storeState.recentOrders = [
      entry,
      ...storeState.recentOrders.filter((o) => o.id !== product.id),
    ].slice(0, 20);
    res.status(201).json({ order: entry, recentOrders: storeState.recentOrders });
  });

  // Protected Admin full state read (includes hidden products, unpublished drafts, all orders)
  app.get('/api/admin/state', requireAdminAuth, (_req: Request, res: Response) => {
    res.json({
      whatsappNumber: storeState.whatsappNumber,
      storeSettings: storeState.storeSettings,
      products: storeState.products,
      blogs: storeState.blogs,
      recentOrders: storeState.recentOrders,
    });
  });

  // Protected Admin state mutation
  app.put('/api/admin/state', requireAdminAuth, (req: Request, res: Response) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<
      string,
      unknown
    >;

    if (body.whatsappNumber !== undefined) {
      const cleanPhone = sanitizePhoneNumber(body.whatsappNumber);
      if (cleanPhone.length < 6 || cleanPhone.length > 15) {
        res.status(400).json({ error: 'Invalid WhatsApp phone number (must be 6-15 digits).' });
        return;
      }
      storeState.whatsappNumber = cleanPhone;
    }

    if (body.storeSettings !== undefined) {
      storeState.storeSettings = sanitizeStoreSettings(body.storeSettings);
    }

    if (body.products !== undefined) {
      const validProducts = sanitizeProductsPayload(body.products);
      if (!validProducts) {
        res.status(400).json({ error: 'Invalid products payload.' });
        return;
      }
      storeState.products = validProducts;
    }

    if (body.blogs !== undefined) {
      const validBlogs = sanitizeBlogsPayload(body.blogs);
      if (!validBlogs) {
        res.status(400).json({ error: 'Invalid blogs payload.' });
        return;
      }
      storeState.blogs = validBlogs;
    }

    if (body.recentOrders !== undefined) {
      const validOrders = sanitizeOrdersPayload(body.recentOrders);
      if (!validOrders) {
        res.status(400).json({ error: 'Invalid orders payload.' });
        return;
      }
      storeState.recentOrders = validOrders;
    }

    res.json({
      whatsappNumber: storeState.whatsappNumber,
      storeSettings: storeState.storeSettings,
      products: storeState.products,
      blogs: storeState.blogs,
      recentOrders: storeState.recentOrders,
    });
  });

  // Protected Admin raster image upload (saves sanitized image and returns clean /uploads/<id>.<ext> URL)
  app.post('/api/admin/upload-image', requireAdminAuth, (req: Request, res: Response) => {
    const parsed = parseSafeImageDataUrl(req.body?.dataUrl);
    if (!parsed.ok || !parsed.buffer || !parsed.ext || !parsed.mimeType) {
      res.status(400).json({ error: parsed.error || 'Invalid image upload.' });
      return;
    }

    const fileName = `${crypto.randomBytes(12).toString('hex')}.${parsed.ext}`;
    uploadedImages.set(fileName, { mimeType: parsed.mimeType, buffer: parsed.buffer });
    if (uploadedImages.size > MAX_CACHED_UPLOADS) {
      const oldest = uploadedImages.keys().next().value;
      if (oldest) uploadedImages.delete(oldest);
    }

    try {
      fs.mkdirSync(uploadsDir, { recursive: true });
      fs.writeFileSync(path.join(uploadsDir, fileName), parsed.buffer);
    } catch {
      // Fall back safely to in-memory cache if disk is read-only
    }

    res.status(201).json({ url: `/uploads/${fileName}` });
  });

  // Safe public serving of uploaded product/blog images (strict random hex filename allowlist)
  app.get('/uploads/:filename', (req: Request, res: Response) => {
    const filename = String(req.params.filename || '');
    const match = filename.match(/^([a-f0-9]{24})\.(jpg|png|webp|gif)$/);
    if (!match) {
      res.status(404).end();
      return;
    }
    const extToMime: Record<string, string> = {
      jpg: 'image/jpeg',
      png: 'image/png',
      webp: 'image/webp',
      gif: 'image/gif',
    };
    const cached = uploadedImages.get(filename);
    if (cached) {
      res.setHeader('Content-Type', cached.mimeType);
      res.setHeader('Cache-Control', 'public, max-age=86400');
      res.send(cached.buffer);
      return;
    }
    const diskPath = path.join(uploadsDir, filename);
    if (fs.existsSync(diskPath)) {
      res.setHeader('Content-Type', extToMime[match[2]] || 'application/octet-stream');
      res.setHeader('Cache-Control', 'public, max-age=86400');
      res.sendFile(diskPath);
      return;
    }
    res.status(404).end();
  });

  // Dynamic Google SEO Sitemap XML (published blogs only)
  app.get('/sitemap.xml', (req: Request, res: Response) => {
    const origin = process.env.APP_URL && /^https?:\/\//i.test(process.env.APP_URL)
      ? process.env.APP_URL
      : buildRequestOrigin(req);
    const xml = generateSitemapXml(storeState.blogs, origin);
    res.setHeader('Content-Type', 'application/xml; charset=utf-8');
    res.send(xml);
  });

  // Unknown /api/* route handler (returns clean JSON 404 instead of HTML)
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Safe error middleware (never exposes stack traces or internal details)
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const errObj = err as { type?: string; status?: number; name?: string } | null;
    if (errObj && errObj.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload exceeds the 1MB limit.' });
      return;
    }
    if (errObj && (errObj.type === 'entity.parse.failed' || errObj.status === 400)) {
      res.status(400).json({ error: 'Invalid JSON request body.' });
      return;
    }
    res.status(500).json({ error: 'Internal server error.' });
  });

  // Mount Vite middleware in dev, or serve built dist/ in production
  if (!options.disableVite) {
    if (!IS_PROD) {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true, hmr: false },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(__dirname, 'dist');
      app.use(express.static(distDir, { index: 'index.html' }));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  return app;
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectRun) {
  createServerApp()
    .then((app) => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`CareVault Pharmacy hardened server running on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((error) => {
      console.error('Failed to start CareVault Pharmacy server:', error instanceof Error ? error.message : 'Unknown error');
      process.exit(1);
    });
}
