import { createServer } from 'node:http';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import pg from 'pg';

const { Pool } = pg;

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const BASE_WAITLIST_COUNT = 5676;
const ADMIN_KEY = (process.env.ADMIN_KEY || '').trim();
const DATABASE_URL = (process.env.DATABASE_URL || '').trim();
const DEFAULT_PUBLIC_URL = 'https://dove-waitlist-79zsy.sevalla.app';
const CONFIGURED_PUBLIC_URL = (process.env.PUBLIC_URL || '').trim().replace(/\/+$/, '');
const RAW_GOOGLE_VERIFICATION = (process.env.GOOGLE_SITE_VERIFICATION || '').trim();
const GOOGLE_VERIFICATION_FILE = (process.env.GOOGLE_SITE_VERIFICATION_FILE || '').trim();
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const ROOT_DIR = resolve(import.meta.dirname ?? process.cwd());
const PUBLIC_DIR = join(ROOT_DIR, 'public');
const DATA_DIR = resolve(process.env.DATA_DIR || join(ROOT_DIR, 'data'));
const DATA_FILE = join(DATA_DIR, 'waitlist.json');
const LOCAL_KEY_FILE = join(DATA_DIR, '.waitlist.key');

mkdirSync(DATA_DIR, { recursive: true });

// ---- Cryptographic Keys & AES-256-GCM Encryption at Rest ----

function resolveMasterSecret() {
  const explicitEnc = (process.env.DATA_ENCRYPTION_KEY || '').trim();
  if (explicitEnc.length >= 16) return explicitEnc;

  if (ADMIN_KEY.length >= 12) {
    if (IS_PRODUCTION) {
      console.warn('[security] DATA_ENCRYPTION_KEY not set; deriving field encryption key via HKDF.');
    }
    return `derived-from-admin:${ADMIN_KEY}`;
  }

  try {
    if (existsSync(LOCAL_KEY_FILE)) {
      const existing = readFileSync(LOCAL_KEY_FILE, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = randomBytes(48).toString('hex');
    writeFileSync(LOCAL_KEY_FILE, generated, { mode: 0o600 });
    try {
      chmodSync(LOCAL_KEY_FILE, 0o600);
    } catch {}
    return generated;
  } catch {
    return randomBytes(48).toString('hex');
  }
}

const MASTER_SECRET = resolveMasterSecret();
const FIELD_ENC_KEY = Buffer.from(
  hkdfSync('sha256', MASTER_SECRET, 'dove-waitlist-salt-v1', 'field-aes-256-gcm', 32),
);
const BLIND_INDEX_KEY = Buffer.from(
  hkdfSync('sha256', MASTER_SECRET, 'dove-waitlist-salt-v1', 'email-blind-index', 32),
);
const TOKEN_SIGNING_KEY = Buffer.from(
  hkdfSync('sha256', MASTER_SECRET, 'dove-waitlist-salt-v1', 'session-hmac-sha256', 32),
);

const ENC_PREFIX = 'enc:v1:';

function encryptField(plaintext) {
  if (plaintext === null || plaintext === undefined) return '';
  const str = String(plaintext);
  if (!str) return '';
  if (str.startsWith(ENC_PREFIX)) return str;
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', FIELD_ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(str, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

function decryptField(stored) {
  if (!stored || typeof stored !== 'string') return '';
  if (!stored.startsWith(ENC_PREFIX)) return stored;
  const rest = stored.slice(ENC_PREFIX.length);
  const parts = rest.split(':');
  if (parts.length !== 3) return '';
  try {
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ciphertext = Buffer.from(parts[2], 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', FIELD_ENC_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

function hashEmail(email) {
  return createHmac('sha256', BLIND_INDEX_KEY)
    .update(String(email || '').trim().toLowerCase())
    .digest('hex');
}

// ---- Signed Member & Admin Session Tokens ----

const MEMBER_COOKIE = 'dove_waitlist_member';
const ADMIN_COOKIE = 'dove_waitlist_admin';
const ADMIN_SESSION_TTL_SEC = 2 * 60 * 60; // 2 hours

function signMemberToken(entryId, code) {
  const payload = `${entryId}.${code}`;
  const sig = createHmac('sha256', TOKEN_SIGNING_KEY).update(`wl-member:${payload}`).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyMemberToken(token, expectedCode) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [entryId, code, sig] = parts;
  if (!entryId || !code || !sig) return null;
  if (expectedCode && code !== expectedCode) return null;
  const expectedSig = createHmac('sha256', TOKEN_SIGNING_KEY)
    .update(`wl-member:${entryId}.${code}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  return { entryId, code };
}

function signAdminSession() {
  const exp = Math.floor(Date.now() / 1000) + ADMIN_SESSION_TTL_SEC;
  const nonce = randomBytes(12).toString('base64url');
  const payload = `${exp}.${nonce}`;
  const sig = createHmac('sha256', TOKEN_SIGNING_KEY).update(`wl-admin:${payload}`).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyAdminSession(token) {
  if (!token || typeof token !== 'string' || !ADMIN_KEY) return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [expStr, nonce, sig] = parts;
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000) || !nonce) return false;
  const expectedSig = createHmac('sha256', TOKEN_SIGNING_KEY)
    .update(`wl-admin:${expStr}.${nonce}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  return a.length === b.length && timingSafeEqual(a, b);
}

function parseCookies(req) {
  const raw = String(req.headers.cookie || '');
  const out = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function buildCookieHeader(name, value, maxAgeSec, req, sameSite = 'Lax') {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const isHttps = proto === 'https' || IS_PRODUCTION;
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    `SameSite=${sameSite}`,
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

// ---- Input Sanitization & Security Helpers ----

function sanitizeText(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<\/?[a-z][a-z0-9-]*(?:\s+[^>]*)?>/gi, '')
    .replace(/\bon[a-z]{2,20}\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
    .replace(/(?:javascript|vbscript|data:text\/html)\s*:/gi, '')
    .trim();
}

function extractGoogleMetaToken(raw) {
  if (!raw) return '';
  const match = raw.match(/content=["']([^"']+)["']/i);
  if (match?.[1]) return match[1].trim();
  if (/^google[a-z0-9]+\.html$/i.test(raw)) return '';
  return raw;
}

function resolveGoogleHtmlFilename() {
  if (GOOGLE_VERIFICATION_FILE) {
    return GOOGLE_VERIFICATION_FILE.replace(/^\/+/, '');
  }
  if (/^google[a-z0-9]+\.html$/i.test(RAW_GOOGLE_VERIFICATION)) {
    return RAW_GOOGLE_VERIFICATION;
  }
  return '';
}

const GOOGLE_SITE_VERIFICATION_TOKEN = extractGoogleMetaToken(RAW_GOOGLE_VERIFICATION);
const GOOGLE_SITE_VERIFICATION_HTML = resolveGoogleHtmlFilename();

function escapeHtmlAttr(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

const VALID_HOST_RE = /^[a-z0-9.-]+(?::\d{1,5})?$/i;

function resolvePublicOrigin(req) {
  if (CONFIGURED_PUBLIC_URL) return CONFIGURED_PUBLIC_URL;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (host && VALID_HOST_RE.test(host) && !host.startsWith('127.0.0.1') && !host.startsWith('localhost')) {
    const protoRaw = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim().toLowerCase();
    const proto = protoRaw === 'http' ? 'http' : 'https';
    return `${proto}://${host}`.replace(/\/+$/, '');
  }
  return DEFAULT_PUBLIC_URL;
}

function renderIndexHtml(origin) {
  const indexPath = join(PUBLIC_DIR, 'index.html');
  let html = readFileSync(indexPath, 'utf8');
  const metaTag = GOOGLE_SITE_VERIFICATION_TOKEN
    ? `<meta name="google-site-verification" content="${escapeHtmlAttr(GOOGLE_SITE_VERIFICATION_TOKEN)}" />`
    : '';
  html = html.replace('<!-- GOOGLE_SITE_VERIFICATION_META -->', metaTag);
  if (origin && origin !== DEFAULT_PUBLIC_URL) {
    html = html.replaceAll(DEFAULT_PUBLIC_URL, origin);
  }
  return html;
}

function securityHeaders(req, extra = {}) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    ...extra,
  };
  if (IS_PRODUCTION || proto === 'https') {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload';
  }
  return headers;
}

// ---- Per-IP Sliding-Window Rate Limiting ----

const rateBuckets = new Map();

function getClientIp(req) {
  const cfIp = String(req.headers['cf-connecting-ip'] || '').trim();
  const realIp = String(req.headers['x-real-ip'] || '').trim();
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return cfIp || realIp || forwarded || req.socket?.remoteAddress || 'unknown';
}

function checkRateLimit(bucketKey, maxRequests, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  const recent = (rateBuckets.get(bucketKey) || []).filter((ts) => ts > cutoff);
  if (recent.length >= maxRequests) {
    rateBuckets.set(bucketKey, recent);
    const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
    return { allowed: false, retryAfterSec };
  }
  recent.push(now);
  rateBuckets.set(bucketKey, recent);
  if (rateBuckets.size > 10_000) {
    for (const [k, list] of rateBuckets.entries()) {
      if (list.every((ts) => ts <= cutoff)) rateBuckets.delete(k);
    }
  }
  return { allowed: true, retryAfterSec: 0 };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon',
};

let pool = null;
if (DATABASE_URL) {
  const isInternal =
    DATABASE_URL.includes('.svc.cluster.local') ||
    DATABASE_URL.includes('localhost') ||
    DATABASE_URL.includes('127.0.0.1') ||
    DATABASE_URL.includes('sslmode=disable');
  pool = new Pool({
    connectionString: DATABASE_URL,
    ssl: isInternal ? false : { rejectUnauthorized: false },
    max: 10,
  });
}

function loadFileState() {
  try {
    if (existsSync(DATA_FILE)) {
      const parsed = JSON.parse(readFileSync(DATA_FILE, 'utf8'));
      const rawEntries = Array.isArray(parsed.entries) ? parsed.entries : [];
      let needsEncryptMigration = false;
      const entries = rawEntries.map((r) => {
        const wasPlain =
          (r.email && !String(r.email).startsWith(ENC_PREFIX)) ||
          (r.name && !String(r.name).startsWith(ENC_PREFIX)) ||
          (r.dream && !String(r.dream).startsWith(ENC_PREFIX));
        if (wasPlain) needsEncryptMigration = true;
        const email = decryptField(r.email).trim().toLowerCase();
        return {
          ...r,
          name: decryptField(r.name),
          email,
          emailHash: r.emailHash || hashEmail(email),
          country: decryptField(r.country),
          dream: decryptField(r.dream),
        };
      });
      return {
        totalVisits: Number(parsed.totalVisits || 0),
        entries,
        countedSessions: new Set(Array.isArray(parsed.countedSessions) ? parsed.countedSessions.slice(-5000) : []),
        refClickKeys: new Set(Array.isArray(parsed.refClickKeys) ? parsed.refClickKeys.slice(-10000) : []),
        needsEncryptMigration,
      };
    }
  } catch {
    // Fall back to clean initial state
  }
  return {
    totalVisits: 0,
    entries: [],
    countedSessions: new Set(),
    refClickKeys: new Set(),
    needsEncryptMigration: false,
  };
}

const state = {
  totalVisits: 0,
  entries: [],
  countedSessions: new Set(),
  refClickKeys: new Set(),
};

const activeSessions = new Map(); // sessionId -> lastSeenMs
const sseClients = new Set();

function persistFileState() {
  if (pool) return;
  try {
    const encryptedEntries = state.entries.map((e) => ({
      ...e,
      name: encryptField(e.name),
      email: encryptField(e.email),
      emailHash: e.emailHash || hashEmail(e.email),
      country: encryptField(e.country),
      dream: encryptField(e.dream),
    }));
    writeFileSync(
      DATA_FILE,
      JSON.stringify(
        {
          totalVisits: state.totalVisits,
          entries: encryptedEntries,
          countedSessions: Array.from(state.countedSessions).slice(-5000),
          refClickKeys: Array.from(state.refClickKeys).slice(-10000),
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );
  } catch (err) {
    console.error('Failed to persist waitlist data:', err);
  }
}

async function initStorage() {
  if (!pool) {
    const loaded = loadFileState();
    state.totalVisits = loaded.totalVisits;
    state.entries = loaded.entries;
    state.countedSessions = loaded.countedSessions;
    state.refClickKeys = loaded.refClickKeys;
    if (loaded.needsEncryptMigration) {
      persistFileState();
    }
    return;
  }

  await pool.query(`
    CREATE SCHEMA IF NOT EXISTS waitlist;

    CREATE TABLE IF NOT EXISTS waitlist.meta (
      key TEXT PRIMARY KEY,
      value_int BIGINT NOT NULL DEFAULT 0
    );

    INSERT INTO waitlist.meta (key, value_int)
    VALUES ('total_visits', 0)
    ON CONFLICT (key) DO NOTHING;

    CREATE TABLE IF NOT EXISTS waitlist.sessions (
      session_id TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS waitlist.ref_clicks (
      click_key TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS waitlist.entries (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      email_hash TEXT,
      country TEXT NOT NULL DEFAULT '',
      age INTEGER,
      dream TEXT NOT NULL DEFAULT '',
      code TEXT NOT NULL UNIQUE,
      referred_by TEXT,
      base_position INTEGER NOT NULL,
      boost_spots INTEGER NOT NULL DEFAULT 0,
      referrals_count INTEGER NOT NULL DEFAULT 0,
      shares_count INTEGER NOT NULL DEFAULT 0,
      share_channels JSONB NOT NULL DEFAULT '[]'::jsonb,
      link_clicks INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE waitlist.entries ADD COLUMN IF NOT EXISTS email_hash TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS waitlist_entries_email_hash_idx ON waitlist.entries (email_hash) WHERE email_hash IS NOT NULL;
  `);

  const metaRes = await pool.query(`SELECT value_int FROM waitlist.meta WHERE key = 'total_visits'`);
  state.totalVisits = Number(metaRes.rows[0]?.value_int || 0);

  const sessRes = await pool.query(`SELECT session_id FROM waitlist.sessions ORDER BY created_at DESC LIMIT 20000`);
  state.countedSessions = new Set(sessRes.rows.map((r) => r.session_id));

  const clickRes = await pool.query(`SELECT click_key FROM waitlist.ref_clicks ORDER BY created_at DESC LIMIT 20000`);
  state.refClickKeys = new Set(clickRes.rows.map((r) => r.click_key));

  const entriesRes = await pool.query(`
    SELECT id, name, email, email_hash, country, age, dream, code, referred_by,
           base_position, boost_spots, referrals_count, shares_count,
           share_channels, link_clicks, created_at
    FROM waitlist.entries
    ORDER BY base_position ASC, created_at ASC
  `);

  state.entries = [];
  for (const r of entriesRes.rows) {
    const plainEmail = decryptField(r.email).trim().toLowerCase();
    const plainName = decryptField(r.name);
    const plainCountry = decryptField(r.country || '');
    const plainDream = decryptField(r.dream || '');
    const emailHash = r.email_hash || hashEmail(plainEmail);

    // Transparently encrypt any legacy plaintext DB rows at rest
    if (
      !String(r.email).startsWith(ENC_PREFIX) ||
      !String(r.name).startsWith(ENC_PREFIX) ||
      !r.email_hash
    ) {
      await pool.query(
        `UPDATE waitlist.entries
         SET name = $1, email = $2, email_hash = $3, country = $4, dream = $5
         WHERE id = $6`,
        [
          encryptField(plainName),
          encryptField(plainEmail),
          emailHash,
          encryptField(plainCountry),
          encryptField(plainDream),
          r.id,
        ],
      );
    }

    state.entries.push({
      id: r.id,
      name: plainName,
      email: plainEmail,
      emailHash,
      country: plainCountry,
      age: r.age === null || r.age === undefined ? null : Number(r.age),
      dream: plainDream,
      code: r.code,
      referredBy: r.referred_by || null,
      basePosition: Number(r.base_position),
      boostSpots: Number(r.boost_spots || 0),
      referralsCount: Number(r.referrals_count || 0),
      sharesCount: Number(r.shares_count || 0),
      shareChannels: Array.isArray(r.share_channels) ? r.share_channels : [],
      linkClicks: Number(r.link_clicks || 0),
      createdAt: new Date(r.created_at).toISOString(),
    });
  }
}

function pruneActiveSessions() {
  const cutoff = Date.now() - 45_000;
  let removed = false;
  for (const [sid, ts] of activeSessions.entries()) {
    if (ts < cutoff) {
      activeSessions.delete(sid);
      removed = true;
    }
  }
  if (activeSessions.size > 10_000) {
    const oldest = Array.from(activeSessions.entries()).sort((a, b) => a[1] - b[1]);
    for (let i = 0; i < oldest.length - 10_000; i++) {
      activeSessions.delete(oldest[i][0]);
      removed = true;
    }
  }
  return removed;
}

function getEffectivePosition(entry) {
  const basePos = Number(entry.basePosition || BASE_WAITLIST_COUNT + 1);
  const boost = Number(entry.boostSpots || 0);
  return Math.max(1, basePos - boost);
}

function getStatsSnapshot() {
  pruneActiveSessions();
  return {
    totalWaiting: BASE_WAITLIST_COUNT + state.entries.length,
    activeVisitors: Math.max(1, activeSessions.size),
    updatedAt: new Date().toISOString(),
  };
}

function getAdminStatsSnapshot() {
  return {
    ...getStatsSnapshot(),
    registeredCount: state.entries.length,
    totalVisits: state.totalVisits,
    storageMode: pool ? 'postgres' : 'file',
    encryptionAtRest: 'aes-256-gcm',
  };
}

function sanitizeEntry(entry) {
  return {
    name: entry.name || 'Early Member',
    email: entry.email,
    country: entry.country || '',
    age: entry.age ?? null,
    code: entry.code,
    basePosition: entry.basePosition,
    position: getEffectivePosition(entry),
    boostSpots: Number(entry.boostSpots || 0),
    referralsCount: Number(entry.referralsCount || 0),
    sharesCount: Number(entry.sharesCount || 0),
    linkClicks: Number(entry.linkClicks || 0),
    createdAt: entry.createdAt,
  };
}

function sanitizePublicExistingSummary(entry) {
  return {
    code: entry.code,
    position: getEffectivePosition(entry),
    boostSpots: Number(entry.boostSpots || 0),
    referralsCount: Number(entry.referralsCount || 0),
    sharesCount: Number(entry.sharesCount || 0),
    linkClicks: Number(entry.linkClicks || 0),
  };
}

function sanitizeAdminEntry(entry) {
  return {
    ...sanitizeEntry(entry),
    dream: entry.dream || '',
    referredBy: entry.referredBy || null,
    shareChannels: Array.isArray(entry.shareChannels) ? entry.shareChannels : [],
  };
}

function verifyAdminKeyConstantTime(candidate) {
  if (!ADMIN_KEY || !candidate) return false;
  const a = createHash('sha256').update(String(candidate)).digest();
  const b = createHash('sha256').update(ADMIN_KEY).digest();
  return timingSafeEqual(a, b);
}

function checkAdminAuth(req) {
  if (!ADMIN_KEY) {
    return {
      ok: false,
      status: 503,
      error: 'ADMIN_KEY environment variable is not configured on this server.',
    };
  }
  const cookies = parseCookies(req);
  if (cookies[ADMIN_COOKIE] && verifyAdminSession(cookies[ADMIN_COOKIE])) {
    return { ok: true };
  }
  const authHeader = String(req.headers.authorization || '');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const headerKey = String(req.headers['x-admin-key'] || '').trim();
  const provided = bearer || headerKey;
  if (!provided) {
    return { ok: false, status: 401, error: 'Admin authentication required.' };
  }
  if (!verifyAdminKeyConstantTime(provided)) {
    return { ok: false, status: 401, error: 'Invalid admin key.' };
  }
  return { ok: true };
}

function csvCell(value) {
  let str = String(value ?? '');
  // Mitigate CSV/Spreadsheet formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function broadcastStats() {
  const payload = `event: stats\ndata: ${JSON.stringify(getStatsSnapshot())}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

setInterval(() => {
  if (pruneActiveSessions()) {
    broadcastStats();
  }
}, 15_000).unref();

function makeCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = 'DOVE-';
  const bytes = randomBytes(5);
  for (let i = 0; i < 5; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function sendJson(req, res, status, data, extraHeaders = {}) {
  res.writeHead(
    status,
    securityHeaders(req, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      ...extraHeaders,
    }),
  );
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    let body = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        req.destroy();
        rejectBody(new Error('Request body read timeout'));
      }
    }, 10_000);

    req.on('data', (chunk) => {
      if (settled) return;
      body += chunk;
      if (body.length > 64_000) {
        settled = true;
        clearTimeout(timer);
        req.destroy();
        rejectBody(new Error('Request body too large'));
      }
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (!body.trim()) return resolveBody({});
      try {
        resolveBody(JSON.parse(body));
      } catch {
        rejectBody(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectBody(err);
    });
  });
}

const VALID_SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,80}$/;

function addBoundedSet(set, key, maxSize = 50_000) {
  set.add(key);
  if (set.size > maxSize) {
    const first = set.values().next().value;
    if (first !== undefined) set.delete(first);
  }
}

async function dbRecordVisit({ sessionId, refCode }) {
  let countVisit = false;
  let boostReferrer = null;

  if (sessionId && VALID_SESSION_ID_RE.test(sessionId)) {
    activeSessions.set(sessionId, Date.now());
    if (!state.countedSessions.has(sessionId)) {
      addBoundedSet(state.countedSessions, sessionId);
      state.totalVisits += 1;
      countVisit = true;
    }
  } else {
    state.totalVisits += 1;
    countVisit = true;
  }

  if (refCode && sessionId && VALID_SESSION_ID_RE.test(sessionId)) {
    const clickKey = `${refCode}:${sessionId}`;
    if (!state.refClickKeys.has(clickKey)) {
      const referrer = state.entries.find((e) => e.code === refCode);
      if (referrer) {
        addBoundedSet(state.refClickKeys, clickKey);
        referrer.linkClicks = Number(referrer.linkClicks || 0) + 1;
        referrer.boostSpots = Number(referrer.boostSpots || 0) + 5;
        boostReferrer = { clickKey, referrer };
      }
    }
  }

  if (pool && (countVisit || boostReferrer)) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (countVisit) {
        if (sessionId && VALID_SESSION_ID_RE.test(sessionId)) {
          const ins = await client.query(
            `INSERT INTO waitlist.sessions (session_id) VALUES ($1) ON CONFLICT DO NOTHING`,
            [sessionId],
          );
          if (ins.rowCount > 0) {
            await client.query(
              `UPDATE waitlist.meta SET value_int = value_int + 1 WHERE key = 'total_visits'`,
            );
          }
        } else {
          await client.query(
            `UPDATE waitlist.meta SET value_int = value_int + 1 WHERE key = 'total_visits'`,
          );
        }
      }
      if (boostReferrer) {
        const insClick = await client.query(
          `INSERT INTO waitlist.ref_clicks (click_key) VALUES ($1) ON CONFLICT DO NOTHING`,
          [boostReferrer.clickKey],
        );
        if (insClick.rowCount > 0) {
          await client.query(
            `UPDATE waitlist.entries
             SET link_clicks = link_clicks + 1, boost_spots = boost_spots + 5
             WHERE code = $1`,
            [boostReferrer.referrer.code],
          );
        }
      }
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  } else if (countVisit || boostReferrer) {
    persistFileState();
  }
}

async function dbSaveNewEntry(entry, referrerCode) {
  if (!pool) {
    state.entries.push(entry);
    persistFileState();
    return entry;
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO waitlist.entries (
        id, name, email, email_hash, country, age, dream, code, referred_by,
        base_position, boost_spots, referrals_count, shares_count,
        share_channels, link_clicks, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15,$16)`,
      [
        entry.id,
        encryptField(entry.name),
        encryptField(entry.email),
        entry.emailHash || hashEmail(entry.email),
        encryptField(entry.country),
        entry.age,
        encryptField(entry.dream),
        entry.code,
        entry.referredBy,
        entry.basePosition,
        entry.boostSpots,
        entry.referralsCount,
        entry.sharesCount,
        JSON.stringify(entry.shareChannels || []),
        entry.linkClicks,
        entry.createdAt,
      ],
    );

    if (referrerCode) {
      await client.query(
        `UPDATE waitlist.entries
         SET referrals_count = referrals_count + 1, boost_spots = boost_spots + 25
         WHERE code = $1`,
        [referrerCode],
      );
    }

    await client.query('COMMIT');
    state.entries.push(entry);
    return entry;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

async function dbSaveShare(entry) {
  if (!pool) {
    persistFileState();
    return;
  }
  await pool.query(
    `UPDATE waitlist.entries
     SET shares_count = $1, boost_spots = $2, share_channels = $3::jsonb
     WHERE code = $4`,
    [
      entry.sharesCount,
      entry.boostSpots,
      JSON.stringify(entry.shareChannels || []),
      entry.code,
    ],
  );
}

const server = createServer(async (req, res) => {
  const rawHost = String(req.headers.host || 'localhost');
  const safeHost = VALID_HOST_RE.test(rawHost) ? rawHost : 'localhost';
  const url = new URL(req.url || '/', `http://${safeHost}`);
  const pathname = url.pathname;
  const publicOrigin = resolvePublicOrigin(req);
  const ip = getClientIp(req);

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/robots.txt') {
    const robots = [
      'User-agent: *',
      'Allow: /',
      'Disallow: /admin',
      'Disallow: /api/',
      '',
      `Sitemap: ${publicOrigin}/sitemap.xml`,
      '',
    ].join('\n');
    res.writeHead(
      200,
      securityHeaders(req, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
      }),
    );
    if (req.method === 'HEAD') return res.end();
    return res.end(robots);
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/sitemap.xml') {
    const lastMod = new Date().toISOString().slice(0, 10);
    const sitemap = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
      '  <url>',
      `    <loc>${escapeHtmlAttr(publicOrigin)}/</loc>`,
      `    <lastmod>${lastMod}</lastmod>`,
      '    <changefreq>daily</changefreq>',
      '    <priority>1.0</priority>',
      '  </url>',
      '</urlset>',
      '',
    ].join('\n');
    res.writeHead(
      200,
      securityHeaders(req, {
        'Content-Type': 'application/xml; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
      }),
    );
    if (req.method === 'HEAD') return res.end();
    return res.end(sitemap);
  }

  if (
    (req.method === 'GET' || req.method === 'HEAD') &&
    GOOGLE_SITE_VERIFICATION_HTML &&
    pathname === `/${GOOGLE_SITE_VERIFICATION_HTML}`
  ) {
    res.writeHead(
      200,
      securityHeaders(req, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
      }),
    );
    if (req.method === 'HEAD') return res.end();
    return res.end(`google-site-verification: ${GOOGLE_SITE_VERIFICATION_HTML}`);
  }

  if (req.method === 'GET' && pathname === '/health') {
    return sendJson(req, res, 200, { status: 'ok', ...getStatsSnapshot() });
  }

  if (req.method === 'GET' && pathname === '/api/stats') {
    return sendJson(req, res, 200, getStatsSnapshot());
  }

  if (req.method === 'GET' && pathname === '/api/stream') {
    if (sseClients.size >= 2000) {
      return sendJson(req, res, 503, { error: 'Too many active stream connections' });
    }
    const sid = (url.searchParams.get('sessionId') || '').trim();
    if (sid && VALID_SESSION_ID_RE.test(sid)) {
      activeSessions.set(sid, Date.now());
    }
    res.writeHead(
      200,
      securityHeaders(req, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      }),
    );
    sseClients.add(res);
    res.write(`event: stats\ndata: ${JSON.stringify(getStatsSnapshot())}\n\n`);
    broadcastStats();

    const ping = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(ping);
        sseClients.delete(res);
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(ping);
      sseClients.delete(res);
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/visit') {
    const rl = checkRateLimit(`visit:${ip}`, 60, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Too many requests' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    try {
      const body = await readJsonBody(req);
      const sessionId = String(body.sessionId || '').trim().slice(0, 80);
      const refCode = sanitizeText(String(body.ref || '')).toUpperCase().slice(0, 32);
      await dbRecordVisit({ sessionId, refCode });
      broadcastStats();
      return sendJson(req, res, 200, getStatsSnapshot());
    } catch (err) {
      return sendJson(req, res, 400, { error: err.message || 'Bad request' });
    }
  }

  // Authenticated waitlist member lookup (prevents unauthenticated email/code PII enumeration)
  if (req.method === 'GET' && pathname === '/api/waitlist/me') {
    const rl = checkRateLimit(`me:${ip}`, 60, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Too many requests' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    const cookies = parseCookies(req);
    const headerToken = String(req.headers['x-waitlist-token'] || '').trim();
    const token = headerToken || cookies[MEMBER_COOKIE] || '';
    const verified = verifyMemberToken(token);
    if (!verified) {
      return sendJson(req, res, 401, { error: 'Valid waitlist member token required.' });
    }
    const found = state.entries.find(
      (e) => e.id === verified.entryId && e.code === verified.code,
    );
    if (!found) {
      return sendJson(req, res, 404, { error: 'Waitlist entry not found' });
    }
    return sendJson(req, res, 200, {
      entry: sanitizeEntry(found),
      stats: getStatsSnapshot(),
    });
  }

  if (req.method === 'POST' && pathname === '/api/waitlist/join') {
    const rl = checkRateLimit(`join:${ip}`, 10, 15 * 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Too many signup attempts. Please wait a few minutes.' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    try {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const name = sanitizeText(String(body.name || '')).slice(0, 80);
      const country = sanitizeText(String(body.country || '')).slice(0, 80);
      const ageRaw = body.age === undefined || body.age === null ? '' : String(body.age).trim();
      const ageNum = Number.parseInt(ageRaw, 10);
      const dream = sanitizeText(String(body.dream || '')).slice(0, 280);
      const refCode = sanitizeText(String(body.ref || '')).toUpperCase().slice(0, 32);

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || email.length > 254) {
        return sendJson(req, res, 400, { error: 'Please enter a valid email address.' });
      }
      if (!country) {
        return sendJson(req, res, 400, { error: 'Please enter your country.' });
      }
      if (!ageRaw || !Number.isFinite(ageNum) || ageNum < 13 || ageNum > 120) {
        return sendJson(req, res, 400, { error: 'Please enter a valid age (13–120).' });
      }

      const emailH = hashEmail(email);
      const existing = state.entries.find((e) => e.emailHash === emailH || e.email === email);
      if (existing) {
        const cookies = parseCookies(req);
        const headerToken = String(req.headers['x-waitlist-token'] || '').trim();
        const verified = verifyMemberToken(headerToken || cookies[MEMBER_COOKIE] || '', existing.code);
        return sendJson(req, res, 200, {
          alreadyJoined: true,
          entry: verified ? sanitizeEntry(existing) : sanitizePublicExistingSummary(existing),
          stats: getStatsSnapshot(),
        });
      }

      let code = makeCode();
      while (state.entries.some((e) => e.code === code)) {
        code = makeCode();
      }

      const basePosition = BASE_WAITLIST_COUNT + state.entries.length + 1;
      const entry = {
        id: randomBytes(8).toString('hex'),
        name: name || email.split('@')[0],
        email,
        emailHash: emailH,
        country,
        age: ageNum,
        dream,
        code,
        referredBy: null,
        basePosition,
        boostSpots: 0,
        referralsCount: 0,
        sharesCount: 0,
        shareChannels: [],
        linkClicks: 0,
        createdAt: new Date().toISOString(),
      };

      let referrerCode = null;
      if (refCode) {
        const referrer = state.entries.find((e) => e.code === refCode);
        if (referrer) {
          entry.referredBy = referrer.code;
          referrer.referralsCount = Number(referrer.referralsCount || 0) + 1;
          referrer.boostSpots = Number(referrer.boostSpots || 0) + 25;
          referrerCode = referrer.code;
        }
      }

      await dbSaveNewEntry(entry, referrerCode);
      broadcastStats();

      const memberToken = signMemberToken(entry.id, entry.code);
      return sendJson(
        req,
        res,
        201,
        {
          alreadyJoined: false,
          memberToken,
          entry: sanitizeEntry(entry),
          stats: getStatsSnapshot(),
        },
        {
          'Set-Cookie': buildCookieHeader(MEMBER_COOKIE, memberToken, 365 * 86_400, req, 'Lax'),
        },
      );
    } catch (err) {
      return sendJson(req, res, 400, { error: err.message || 'Could not join waitlist' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/waitlist/share') {
    const rl = checkRateLimit(`share:${ip}`, 30, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Too many share requests' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    try {
      const body = await readJsonBody(req);
      const code = sanitizeText(String(body.code || '')).toUpperCase();
      const channel = sanitizeText(String(body.channel || 'copy')).toLowerCase().slice(0, 24);
      const cookies = parseCookies(req);
      const headerToken = String(req.headers['x-waitlist-token'] || '').trim();
      const verified = verifyMemberToken(headerToken || cookies[MEMBER_COOKIE] || '', code);
      if (!verified) {
        return sendJson(req, res, 401, { error: 'Valid waitlist member token required to boost your code.' });
      }

      const entry = state.entries.find((e) => e.id === verified.entryId && e.code === code);
      if (!entry) {
        return sendJson(req, res, 404, { error: 'Join the waitlist first to earn rank boosts.' });
      }

      if (!Array.isArray(entry.shareChannels)) entry.shareChannels = [];
      entry.sharesCount = Number(entry.sharesCount || 0) + 1;

      let boostedBy = 0;
      if (!entry.shareChannels.includes(channel)) {
        entry.shareChannels.push(channel);
        boostedBy = 5;
        entry.boostSpots = Number(entry.boostSpots || 0) + boostedBy;
      }

      await dbSaveShare(entry);
      broadcastStats();

      return sendJson(req, res, 200, {
        boostedBy,
        entry: sanitizeEntry(entry),
        stats: getStatsSnapshot(),
      });
    } catch (err) {
      return sendJson(req, res, 400, { error: err.message || 'Share update failed' });
    }
  }

  // ---- Admin Auth & Endpoints ----

  if (req.method === 'POST' && pathname === '/api/admin/login') {
    if (!ADMIN_KEY) {
      return sendJson(req, res, 503, { error: 'ADMIN_KEY environment variable is not configured on this server.' });
    }
    const rl = checkRateLimit(`admin-login:${ip}`, 5, 15 * 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Too many admin login attempts. Try again later.' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    try {
      const body = await readJsonBody(req);
      const candidate = String(body.key || '').trim();
      if (!verifyAdminKeyConstantTime(candidate)) {
        return sendJson(req, res, 401, { error: 'Invalid admin key.' });
      }
      const sessionCookie = signAdminSession();
      return sendJson(
        req,
        res,
        200,
        { ok: true },
        {
          'Set-Cookie': buildCookieHeader(ADMIN_COOKIE, sessionCookie, ADMIN_SESSION_TTL_SEC, req, 'Strict'),
        },
      );
    } catch (err) {
      return sendJson(req, res, 400, { error: err.message || 'Bad request' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/admin/logout') {
    return sendJson(
      req,
      res,
      200,
      { ok: true },
      {
        'Set-Cookie': buildCookieHeader(ADMIN_COOKIE, '', 0, req, 'Strict'),
      },
    );
  }

  if (req.method === 'GET' && pathname === '/api/admin/entries') {
    const rl = checkRateLimit(`admin-api:${ip}`, 60, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Rate limit exceeded' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    const auth = checkAdminAuth(req);
    if (!auth.ok) {
      return sendJson(req, res, auth.status, { error: auth.error });
    }
    const entries = state.entries
      .map(sanitizeAdminEntry)
      .sort((a, b) => a.position - b.position || b.createdAt.localeCompare(a.createdAt));
    return sendJson(req, res, 200, {
      stats: getAdminStatsSnapshot(),
      total: entries.length,
      entries,
    });
  }

  if (req.method === 'POST' && pathname === '/api/admin/import') {
    const rl = checkRateLimit(`admin-api:${ip}`, 20, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Rate limit exceeded' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    const auth = checkAdminAuth(req);
    if (!auth.ok) {
      return sendJson(req, res, auth.status, { error: auth.error });
    }
    try {
      const body = await readJsonBody(req);
      const list = Array.isArray(body.entries) ? body.entries : [];
      let imported = 0;
      for (const raw of list) {
        const email = String(raw.email || '').trim().toLowerCase();
        const emailH = hashEmail(email);
        if (!email || state.entries.some((e) => e.emailHash === emailH || e.email === email)) continue;
        const entry = {
          id: String(raw.id || randomBytes(8).toString('hex')),
          name: sanitizeText(String(raw.name || email.split('@')[0])).slice(0, 80),
          email,
          emailHash: emailH,
          country: sanitizeText(String(raw.country || '')).slice(0, 80),
          age: raw.age === null || raw.age === undefined ? null : Number(raw.age),
          dream: sanitizeText(String(raw.dream || '')).slice(0, 280),
          code: sanitizeText(String(raw.code || makeCode())).toUpperCase(),
          referredBy: raw.referredBy ? sanitizeText(String(raw.referredBy)).toUpperCase() : null,
          basePosition: Number(raw.basePosition || BASE_WAITLIST_COUNT + state.entries.length + 1),
          boostSpots: Number(raw.boostSpots || 0),
          referralsCount: Number(raw.referralsCount || 0),
          sharesCount: Number(raw.sharesCount || 0),
          shareChannels: Array.isArray(raw.shareChannels) ? raw.shareChannels : [],
          linkClicks: Number(raw.linkClicks || 0),
          createdAt: raw.createdAt || new Date().toISOString(),
        };
        await dbSaveNewEntry(entry, null);
        imported += 1;
      }
      broadcastStats();
      return sendJson(req, res, 200, { imported, stats: getStatsSnapshot() });
    } catch (err) {
      return sendJson(req, res, 400, { error: err.message || 'Import failed' });
    }
  }

  if (req.method === 'GET' && pathname === '/api/admin/export.csv') {
    const rl = checkRateLimit(`admin-api:${ip}`, 20, 60_000);
    if (!rl.allowed) {
      return sendJson(
        req,
        res,
        429,
        { error: 'Rate limit exceeded' },
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    const auth = checkAdminAuth(req);
    if (!auth.ok) {
      return sendJson(req, res, auth.status, { error: auth.error });
    }
    const entries = state.entries
      .map(sanitizeAdminEntry)
      .sort((a, b) => a.position - b.position || b.createdAt.localeCompare(a.createdAt));
    const header = [
      'Position',
      'Base Position',
      'Boost Spots',
      'Name',
      'Email',
      'Country',
      'Age',
      'Goal',
      'Referral Code',
      'Referred By',
      'Referrals',
      'Link Clicks',
      'Shares',
      'Joined At',
    ].join(',');
    const rows = entries.map((e) =>
      [
        e.position,
        e.basePosition,
        e.boostSpots,
        e.name,
        e.email,
        e.country,
        e.age ?? '',
        e.dream,
        e.code,
        e.referredBy || '',
        e.referralsCount,
        e.linkClicks,
        e.sharesCount,
        e.createdAt,
      ]
        .map(csvCell)
        .join(','),
    );
    const csv = [header, ...rows].join('\r\n');
    res.writeHead(
      200,
      securityHeaders(req, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="dove-waitlist-registrations.csv"',
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
      }),
    );
    return res.end(csv);
  }

  // Static files
  if (req.method === 'GET' || req.method === 'HEAD') {
    if (pathname === '/' || pathname === '/index.html') {
      const indexPath = join(PUBLIC_DIR, 'index.html');
      if (existsSync(indexPath)) {
        res.writeHead(
          200,
          securityHeaders(req, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-cache',
            'X-Robots-Tag': 'index, follow',
          }),
        );
        if (req.method === 'HEAD') return res.end();
        return res.end(renderIndexHtml(publicOrigin));
      }
    }

    const cleanRel =
      pathname === '/admin' || pathname === '/admin/' ? '/admin.html' : pathname;
    const candidate = resolve(join(PUBLIC_DIR, cleanRel));
    if (
      candidate.startsWith(PUBLIC_DIR + '/') &&
      existsSync(candidate) &&
      statSync(candidate).isFile()
    ) {
      const ext = extname(candidate).toLowerCase();
      const headers = securityHeaders(req, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400',
      });
      if (cleanRel === '/admin.html') {
        headers['X-Robots-Tag'] = 'noindex, nofollow';
        headers['X-Frame-Options'] = 'DENY';
      }
      res.writeHead(200, headers);
      if (req.method === 'HEAD') return res.end();
      return res.end(readFileSync(candidate));
    }

    const indexPath = join(PUBLIC_DIR, 'index.html');
    if (existsSync(indexPath)) {
      res.writeHead(
        200,
        securityHeaders(req, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache',
          'X-Robots-Tag': 'index, follow',
        }),
      );
      if (req.method === 'HEAD') return res.end();
      return res.end(renderIndexHtml(publicOrigin));
    }
  }

  sendJson(req, res, 404, { error: 'Not found' });
});

export { server, initStorage };

initStorage()
  .then(() => {
    server.listen(PORT, HOST, () => {
      console.log(`Dove Waitlist running on http://${HOST}:${PORT} (storage=${pool ? 'postgres' : 'file'}, enc=aes-256-gcm)`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize waitlist storage:', err);
    process.exit(1);
  });
