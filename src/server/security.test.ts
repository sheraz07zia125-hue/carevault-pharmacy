import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  createRateLimiter,
  createSessionToken,
  escapeJsonLd,
  extractBearerToken,
  generateSitemapXml,
  hashSecret,
  isSameOriginRequest,
  sanitizeBlogsPayload,
  sanitizeMediaUrl,
  sanitizeProductsPayload,
  sanitizeStoreSettings,
  stripDangerousKeys,
  verifySecret,
  verifySessionToken,
} from './security.ts';

test('hashSecret and verifySecret use unique random salts and verify accurately in constant time', () => {
  const hash1 = hashSecret('StrongPass!2026');
  const hash2 = hashSecret('StrongPass!2026');

  assert.ok(hash1.startsWith('scrypt$'));
  assert.notEqual(hash1, hash2, 'Each hash must use a unique random salt');
  assert.equal(verifySecret('StrongPass!2026', hash1), true);
  assert.equal(verifySecret('StrongPass!2026', hash2), true);
  assert.equal(verifySecret('WrongPass!2026', hash1), false);
  assert.equal(verifySecret('', hash1), false);
  assert.equal(verifySecret('StrongPass!2026', 'malformed-hash'), false);
});

test('createSessionToken and verifySessionToken validate signature, expiry, tampering, and revocation', () => {
  const signingKey = crypto.randomBytes(32);
  const wrongKey = crypto.randomBytes(32);
  const now = 1_750_000_000_000;
  const revoked = new Set<string>();

  const { token, payload } = createSessionToken(signingKey, 60_000, now);
  assert.equal(extractBearerToken(`Bearer ${token}`), token);
  assert.equal(extractBearerToken('Basic abc123'), '');

  // Valid token within TTL
  const ok = verifySessionToken(token, signingKey, revoked, now + 30_000);
  assert.equal(ok.valid, true);
  assert.equal(ok.payload?.jti, payload.jti);

  // Tampered payload rejected
  const [rawPayload, rawSig] = token.split('.');
  const tamperedToken = `${rawPayload}A.${rawSig}`;
  assert.equal(verifySessionToken(tamperedToken, signingKey, revoked, now + 1000).valid, false);

  // Signed with wrong key rejected
  assert.equal(verifySessionToken(token, wrongKey, revoked, now + 1000).valid, false);

  // Expired token rejected
  const expired = verifySessionToken(token, signingKey, revoked, now + 60_001);
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, 'token_expired');

  // Revoked token rejected
  revoked.add(payload.jti);
  const afterRevoke = verifySessionToken(token, signingKey, revoked, now + 1000);
  assert.equal(afterRevoke.valid, false);
  assert.equal(afterRevoke.reason, 'token_revoked');
});

test('createRateLimiter enforces lockout after maxAttempts and recovers after window elapses or reset', () => {
  const limiter = createRateLimiter({ windowMs: 60_000, maxAttempts: 5 });
  const t0 = 1_000_000;

  for (let i = 0; i < 4; i += 1) {
    const res = limiter.record('192.0.2.10', t0 + i * 1000);
    assert.equal(res.allowed, true);
  }
  const fifth = limiter.record('192.0.2.10', t0 + 4000);
  assert.equal(fifth.allowed, false);
  assert.equal(fifth.remaining, 0);
  assert.ok(fifth.retryAfterSec >= 55);

  // Different IP is unaffected
  assert.equal(limiter.check('198.51.100.20', t0 + 5000).allowed, true);

  // Window expires -> allowed again
  assert.equal(limiter.check('192.0.2.10', t0 + 61_000).allowed, true);

  // Manual reset clears lockout immediately
  limiter.record('192.0.2.10', t0 + 62_000);
  limiter.reset('192.0.2.10');
  assert.equal(limiter.check('192.0.2.10', t0 + 62_500).remaining, 5);
});

test('stripDangerousKeys removes __proto__, constructor, and prototype keys recursively', () => {
  const malicious = JSON.parse(
    '{"name":"Safe","__proto__":{"polluted":true},"nested":{"constructor":{"evil":1},"prototype":{"bad":2},"ok":42}}',
  );
  const cleaned = stripDangerousKeys(malicious) as Record<string, unknown>;
  assert.equal(cleaned.name, 'Safe');
  assert.equal(Object.prototype.hasOwnProperty.call(cleaned, '__proto__'), false);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  const nested = cleaned.nested as Record<string, unknown>;
  assert.equal(nested.ok, 42);
  assert.equal(Object.prototype.hasOwnProperty.call(nested, 'constructor'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(nested, 'prototype'), false);
});

test('sanitizeMediaUrl, escapeJsonLd, and isSameOriginRequest block XSS and cross-origin attacks', () => {
  assert.equal(sanitizeMediaUrl('/src/assets/images/med.jpg'), '/src/assets/images/med.jpg');
  assert.equal(sanitizeMediaUrl('https://cdn.example.com/item.webp'), 'https://cdn.example.com/item.webp');
  assert.equal(sanitizeMediaUrl('javascript:alert(document.cookie)'), '');
  assert.equal(sanitizeMediaUrl('data:text/html,<script>alert(1)</script>'), '');
  assert.equal(sanitizeMediaUrl('data:image/svg+xml;base64,PHN2Zz4='), '');
  assert.equal(sanitizeMediaUrl('//evil.example/payload.png'), '');

  const serialized = escapeJsonLd({ title: '</script><script>alert(1)</script>' });
  assert.ok(!serialized.includes('</script>'));
  assert.ok(serialized.includes('\\u003c/script\\u003e'));

  assert.equal(isSameOriginRequest('https://carevault.ae', 'carevault.ae'), true);
  assert.equal(isSameOriginRequest('https://evil.example', 'carevault.ae'), false);
  assert.equal(isSameOriginRequest(undefined, 'carevault.ae'), true);
});

test('payload sanitizers enforce schema bounds, drop unsafe image URLs, and exclude drafts from sitemap', () => {
  const products = sanitizeProductsPayload([
    {
      id: 'p1',
      name: 'Valid Medicine',
      price: 'AED 45.00',
      category: 'Pain Relief',
      imageUrl: 'javascript:alert(1)',
      description: 'Safe tablets',
      hidden: false,
    },
    { id: 'bad', name: '', price: '', category: '' },
  ]);
  assert.ok(products && products.length === 1);
  assert.equal(products[0].imageUrl, '');

  const blogs = sanitizeBlogsPayload([
    {
      id: 'b1',
      slug: 'dubai-flu-guide',
      title: 'Dubai Flu Guide',
      content: 'Helpful pharmacist tips for seasonal recovery in Dubai.',
      coverImage: 'data:image/svg+xml;base64,PHN2Zz4=',
      published: true,
    },
    {
      id: 'b2',
      slug: 'secret-draft',
      title: 'Internal Draft',
      content: 'Unpublished draft content that must not leak.',
      published: false,
    },
  ]);
  assert.ok(blogs && blogs.length === 2);
  assert.equal(blogs[0].coverImage, '');

  const xml = generateSitemapXml(blogs, 'https://carevault.ae');
  assert.ok(xml.includes('dubai-flu-guide'));
  assert.ok(!xml.includes('secret-draft'));

  // Search visibility always remains forced true to prevent Admin lockout
  const settings = sanitizeStoreSettings({ visibility: { showSearch: false } });
  assert.equal(settings.visibility.showSearch, true);
});

test('parseSafeImageDataUrl accepts valid PNG/JPEG signatures and rejects SVG or spoofed payloads', async () => {
  const { parseSafeImageDataUrl } = await import('./security.ts');
  // Valid 1x1 transparent PNG
  const validPng =
    'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';
  const okPng = parseSafeImageDataUrl(validPng);
  assert.equal(okPng.ok, true);
  assert.equal(okPng.mimeType, 'image/png');
  assert.equal(okPng.ext, 'png');

  // Spoofed HTML disguised as image/jpeg (wrong magic bytes)
  const spoofedJpg = `data:image/jpeg;base64,${Buffer.from('<script>alert(1)</script>').toString('base64')}`;
  assert.equal(parseSafeImageDataUrl(spoofedJpg).ok, false);

  // SVG explicitly blocked
  const svgData = `data:image/svg+xml;base64,${Buffer.from('<svg onload="alert(1)"></svg>').toString('base64')}`;
  assert.equal(parseSafeImageDataUrl(svgData).ok, false);
});

test('HttpOnly cookie helpers, CSRF validation, and persistent scrypt credential store enforce security boundaries', async () => {
  const os = await import('node:os');
  const fs = await import('node:fs');
  const path = await import('node:path');
  const {
    ADMIN_SESSION_COOKIE_NAME,
    buildClearSessionCookieHeader,
    buildSessionCookieHeader,
    extractCookieToken,
    isValidCsrfProtection,
    loadPersistedCredentials,
    savePersistedCredentials,
  } = await import('./security.ts');

  const sampleToken = 'eyJzdWIiOiJhZG1pbiJ9.signature_123';
  const setCookie = buildSessionCookieHeader(sampleToken, 1800_000);
  assert.ok(setCookie.includes(`${ADMIN_SESSION_COOKIE_NAME}=${sampleToken}`));
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('Secure'));
  assert.ok(setCookie.includes('SameSite=None'));
  assert.ok(setCookie.includes('Partitioned'));

  const clearCookie = buildClearSessionCookieHeader();
  assert.ok(clearCookie.includes('Max-Age=0'));

  assert.equal(
    extractCookieToken(`other=1; ${ADMIN_SESSION_COOKIE_NAME}=${sampleToken}; theme=light`),
    sampleToken,
  );
  assert.equal(extractCookieToken('other=1'), '');
  assert.equal(extractCookieToken(`${ADMIN_SESSION_COOKIE_NAME}=bad token with spaces`), '');

  // CSRF check
  assert.equal(
    isValidCsrfProtection({ origin: 'https://evil.example', host: 'carevault.ae' }, true),
    false,
  );
  assert.equal(
    isValidCsrfProtection({ origin: 'https://carevault.ae', host: 'carevault.ae' }, true),
    true,
  );
  assert.equal(isValidCsrfProtection({ host: 'carevault.ae' }, true), false);
  assert.equal(
    isValidCsrfProtection({ host: 'carevault.ae', requestedWith: 'CareVault-Admin' }, true),
    true,
  );

  // Persistent credential store writes only salted scrypt hashes and enforces base directory confinement
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'carevault-cred-test-'));
  const credFile = path.join(tmpDir, 'admin-credentials.json');
  try {
    const passHash = hashSecret('VaultPass!987');
    const trigHash = hashSecret('vault-trigger-99');
    assert.equal(
      savePersistedCredentials(
        credFile,
        { passwordHash: passHash, searchTriggerHash: trigHash, updatedAt: new Date().toISOString() },
        tmpDir,
      ),
      true,
    );
    // Rejects traversal outside allowedBaseDir
    assert.equal(
      savePersistedCredentials(
        path.join(tmpDir, '..', 'escape.json'),
        { passwordHash: passHash, searchTriggerHash: trigHash, updatedAt: new Date().toISOString() },
        tmpDir,
      ),
      false,
    );
    // Rejects plaintext password storage
    assert.equal(
      savePersistedCredentials(
        credFile,
        { passwordHash: 'plaintext-not-allowed', searchTriggerHash: null, updatedAt: new Date().toISOString() },
        tmpDir,
      ),
      false,
    );
    const loaded = loadPersistedCredentials(credFile, tmpDir);
    assert.ok(loaded);
    assert.equal(verifySecret('VaultPass!987', loaded.passwordHash), true);
    assert.equal(verifySecret('vault-trigger-99', loaded.searchTriggerHash || ''), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Express backend protects admin routes, verifies trigger/login via env vars, issues HttpOnly cookies, and persists updated credentials', async () => {
  const os = await import('node:os');
  const fs = await import('node:fs');
  const path = await import('node:path');
  const http = await import('node:http');
  const { createServerApp } = await import('../../server.ts');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'carevault-e2e-auth-'));
  const credFile = path.join(tmpDir, 'admin-credentials.json');

  const prevEnvPass = process.env.ADMIN_PASSWORD;
  const prevEnvTrig = process.env.ADMIN_SEARCH_TRIGGER;
  const prevLegacyPass = process.env.ADMIN_PASSCODE;
  const prevLegacyTrig = process.env.ADMIN_SEARCH_CODE;

  process.env.ADMIN_PASSWORD = 'TestAdmin!Password99';
  process.env.ADMIN_SEARCH_TRIGGER = 'secret-trigger-77';
  delete process.env.ADMIN_PASSCODE;
  delete process.env.ADMIN_SEARCH_CODE;

  let server: ReturnType<typeof http.createServer> | null = null;
  let restartedServer: ReturnType<typeof http.createServer> | null = null;

  try {
    const app = await createServerApp({ credentialsPath: credFile, disableVite: true });
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const base = `http://127.0.0.1:${addr.port}`;

    // 1. Unauthenticated admin access is rejected
    const unauthState = await fetch(`${base}/api/admin/state`);
    assert.equal(unauthState.status, 401);

    // 2. Trigger check returns triggered: false for normal query and triggered: true for secret trigger
    const wrongTrig = await fetch(`${base}/api/admin/check-trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'ibuprofen' }),
    });
    assert.equal((await wrongTrig.json()).triggered, false);

    const rightTrig = await fetch(`${base}/api/admin/check-trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'secret-trigger-77' }),
    });
    assert.equal((await rightTrig.json()).triggered, true);

    // 3. Login rejects wrong password and issues HttpOnly cookie for valid password
    const badLogin = await fetch(`${base}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'WrongPassword123' }),
    });
    assert.equal(badLogin.status, 401);

    const goodLogin = await fetch(`${base}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'TestAdmin!Password99' }),
    });
    assert.equal(goodLogin.status, 200);
    const setCookieHeader = goodLogin.headers.get('set-cookie') || '';
    assert.ok(setCookieHeader.includes('carevault_admin_session='));
    assert.ok(setCookieHeader.includes('HttpOnly'));
    const cookiePair = setCookieHeader.split(';')[0];

    // 4. Protected admin state succeeds using ONLY the HttpOnly cookie
    const authedState = await fetch(`${base}/api/admin/state`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(authedState.status, 200);

    // 5. Cookie-authenticated mutation without Origin or X-Requested-With is blocked by CSRF check
    const csrfBlocked = await fetch(`${base}/api/admin/credentials`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
      body: JSON.stringify({
        currentPassword: 'TestAdmin!Password99',
        newSearchTrigger: 'updated-trigger-88',
      }),
    });
    assert.equal(csrfBlocked.status, 403);

    // 6. Updating both Secret Search Trigger and Admin Password succeeds and rotates cookie
    const updateRes = await fetch(`${base}/api/admin/credentials`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'CareVault-Admin',
        Cookie: cookiePair,
      },
      body: JSON.stringify({
        currentPassword: 'TestAdmin!Password99',
        newSearchTrigger: 'updated-trigger-88',
        newPassword: 'Rotated!Password2026',
      }),
    });
    assert.equal(updateRes.status, 200);
    const updateBody = await updateRes.json();
    assert.equal(updateBody.ok, true);
    assert.equal(updateBody.persisted, true);
    const rotatedCookie = (updateRes.headers.get('set-cookie') || '').split(';')[0];
    assert.ok(rotatedCookie.startsWith('carevault_admin_session='));
    assert.notEqual(rotatedCookie, cookiePair);

    // Old session cookie is revoked immediately
    const oldCookieCheck = await fetch(`${base}/api/admin/state`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(oldCookieCheck.status, 401);

    // New session cookie works
    const newCookieCheck = await fetch(`${base}/api/admin/session`, {
      headers: { Cookie: rotatedCookie },
    });
    assert.equal(newCookieCheck.status, 200);

    // Old trigger fails, new trigger succeeds
    const oldTrigCheck = await fetch(`${base}/api/admin/check-trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'secret-trigger-77' }),
    });
    assert.equal((await oldTrigCheck.json()).triggered, false);

    const newTrigCheck = await fetch(`${base}/api/admin/check-trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'updated-trigger-88' }),
    });
    assert.equal((await newTrigCheck.json()).triggered, true);

    // Logout revokes cookie
    const logoutRes = await fetch(`${base}/api/admin/logout`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'CareVault-Admin', Cookie: rotatedCookie },
    });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await fetch(`${base}/api/admin/state`, {
      headers: { Cookie: rotatedCookie },
    });
    assert.equal(afterLogout.status, 401);

    // 7. Persisted credentials survive restart when env vars are unset
    delete process.env.ADMIN_PASSWORD;
    delete process.env.ADMIN_SEARCH_TRIGGER;
    const restartedApp = await createServerApp({ credentialsPath: credFile, disableVite: true });
    restartedServer = http.createServer(restartedApp);
    await new Promise<void>((resolve) => restartedServer!.listen(0, '127.0.0.1', () => resolve()));
    const rAddr = restartedServer.address();
    assert.ok(rAddr && typeof rAddr === 'object');
    const rBase = `http://127.0.0.1:${rAddr.port}`;

    const persistedTrig = await fetch(`${rBase}/api/admin/check-trigger`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'updated-trigger-88' }),
    });
    assert.equal((await persistedTrig.json()).triggered, true);

    const persistedLogin = await fetch(`${rBase}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'Rotated!Password2026' }),
    });
    assert.equal(persistedLogin.status, 200);
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    if (restartedServer) await new Promise<void>((resolve) => restartedServer!.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
    if (prevEnvPass === undefined) delete process.env.ADMIN_PASSWORD;
    else process.env.ADMIN_PASSWORD = prevEnvPass;
    if (prevEnvTrig === undefined) delete process.env.ADMIN_SEARCH_TRIGGER;
    else process.env.ADMIN_SEARCH_TRIGGER = prevEnvTrig;
    if (prevLegacyPass === undefined) delete process.env.ADMIN_PASSCODE;
    else process.env.ADMIN_PASSCODE = prevLegacyPass;
    if (prevLegacyTrig === undefined) delete process.env.ADMIN_SEARCH_CODE;
    else process.env.ADMIN_SEARCH_CODE = prevLegacyTrig;
  }
});


