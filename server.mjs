import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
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

function resolvePublicOrigin(req) {
  if (CONFIGURED_PUBLIC_URL) return CONFIGURED_PUBLIC_URL;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (host && !host.startsWith('127.0.0.1') && !host.startsWith('localhost')) {
    const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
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

const ROOT_DIR = resolve(import.meta.dirname ?? process.cwd());
const PUBLIC_DIR = join(ROOT_DIR, 'public');
const DATA_DIR = resolve(process.env.DATA_DIR || join(ROOT_DIR, 'data'));
const DATA_FILE = join(DATA_DIR, 'waitlist.json');

mkdirSync(DATA_DIR, { recursive: true });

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
      return {
        totalVisits: Number(parsed.totalVisits || 0),
        entries: Array.isArray(parsed.entries) ? parsed.entries : [],
        countedSessions: new Set(Array.isArray(parsed.countedSessions) ? parsed.countedSessions.slice(-5000) : []),
        refClickKeys: new Set(Array.isArray(parsed.refClickKeys) ? parsed.refClickKeys.slice(-10000) : []),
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
    writeFileSync(
      DATA_FILE,
      JSON.stringify(
        {
          totalVisits: state.totalVisits,
          entries: state.entries,
          countedSessions: Array.from(state.countedSessions).slice(-5000),
          refClickKeys: Array.from(state.refClickKeys).slice(-10000),
        },
        null,
        2,
      ),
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
  `);

  const metaRes = await pool.query(`SELECT value_int FROM waitlist.meta WHERE key = 'total_visits'`);
  state.totalVisits = Number(metaRes.rows[0]?.value_int || 0);

  const sessRes = await pool.query(`SELECT session_id FROM waitlist.sessions`);
  state.countedSessions = new Set(sessRes.rows.map((r) => r.session_id));

  const clickRes = await pool.query(`SELECT click_key FROM waitlist.ref_clicks`);
  state.refClickKeys = new Set(clickRes.rows.map((r) => r.click_key));

  const entriesRes = await pool.query(`
    SELECT id, name, email, country, age, dream, code, referred_by,
           base_position, boost_spots, referrals_count, shares_count,
           share_channels, link_clicks, created_at
    FROM waitlist.entries
    ORDER BY base_position ASC, created_at ASC
  `);

  state.entries = entriesRes.rows.map((r) => ({
    id: r.id,
    name: r.name,
    email: r.email,
    country: r.country || '',
    age: r.age === null || r.age === undefined ? null : Number(r.age),
    dream: r.dream || '',
    code: r.code,
    referredBy: r.referred_by || null,
    basePosition: Number(r.base_position),
    boostSpots: Number(r.boost_spots || 0),
    referralsCount: Number(r.referrals_count || 0),
    sharesCount: Number(r.shares_count || 0),
    shareChannels: Array.isArray(r.share_channels) ? r.share_channels : [],
    linkClicks: Number(r.link_clicks || 0),
    createdAt: new Date(r.created_at).toISOString(),
  }));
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
    baseWaitlistCount: BASE_WAITLIST_COUNT,
    registeredCount: state.entries.length,
    totalWaiting: BASE_WAITLIST_COUNT + state.entries.length,
    activeVisitors: Math.max(1, activeSessions.size),
    totalVisits: state.totalVisits,
    storageMode: pool ? 'postgres' : 'file',
    updatedAt: new Date().toISOString(),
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

function sanitizeAdminEntry(entry) {
  return {
    ...sanitizeEntry(entry),
    dream: entry.dream || '',
    referredBy: entry.referredBy || null,
    shareChannels: Array.isArray(entry.shareChannels) ? entry.shareChannels : [],
  };
}

function checkAdminAuth(req, url) {
  if (!ADMIN_KEY) {
    return {
      ok: false,
      status: 503,
      error: 'ADMIN_KEY environment variable is not configured on this server.',
    };
  }
  const authHeader = String(req.headers.authorization || '');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const headerKey = String(req.headers['x-admin-key'] || '').trim();
  const queryKey = String(url.searchParams.get('key') || '').trim();
  const provided = bearer || headerKey || queryKey;
  if (!provided) {
    return { ok: false, status: 401, error: 'Admin key required.' };
  }
  const a = createHash('sha256').update(provided).digest();
  const b = createHash('sha256').update(ADMIN_KEY).digest();
  if (!timingSafeEqual(a, b)) {
    return { ok: false, status: 401, error: 'Invalid admin key.' };
  }
  return { ok: true };
}

function csvCell(value) {
  const str = String(value ?? '');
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

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 256_000) {
        rejectBody(new Error('Request body too large'));
      }
    });
    req.on('end', () => {
      if (!body.trim()) return resolveBody({});
      try {
        resolveBody(JSON.parse(body));
      } catch {
        rejectBody(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', rejectBody);
  });
}

async function dbRecordVisit({ sessionId, refCode }) {
  let countVisit = false;
  let boostReferrer = null;

  if (sessionId) {
    activeSessions.set(sessionId, Date.now());
    if (!state.countedSessions.has(sessionId)) {
      state.countedSessions.add(sessionId);
      state.totalVisits += 1;
      countVisit = true;
    }
  } else {
    state.totalVisits += 1;
    countVisit = true;
  }

  if (refCode && sessionId) {
    const clickKey = `${refCode}:${sessionId}`;
    if (!state.refClickKeys.has(clickKey)) {
      const referrer = state.entries.find((e) => e.code === refCode);
      if (referrer) {
        state.refClickKeys.add(clickKey);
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
        if (sessionId) {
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
        id, name, email, country, age, dream, code, referred_by,
        base_position, boost_spots, referrals_count, shares_count,
        share_channels, link_clicks, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15)`,
      [
        entry.id,
        entry.name,
        entry.email,
        entry.country,
        entry.age,
        entry.dream,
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
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const publicOrigin = resolvePublicOrigin(req);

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
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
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
    res.writeHead(200, {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
    if (req.method === 'HEAD') return res.end();
    return res.end(sitemap);
  }

  if (
    (req.method === 'GET' || req.method === 'HEAD') &&
    GOOGLE_SITE_VERIFICATION_HTML &&
    pathname === `/${GOOGLE_SITE_VERIFICATION_HTML}`
  ) {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-cache',
    });
    if (req.method === 'HEAD') return res.end();
    return res.end(`google-site-verification: ${GOOGLE_SITE_VERIFICATION_HTML}`);
  }

  if (req.method === 'GET' && pathname === '/health') {
    return sendJson(res, 200, { status: 'ok', ...getStatsSnapshot() });
  }

  if (req.method === 'GET' && pathname === '/api/stats') {
    return sendJson(res, 200, getStatsSnapshot());
  }

  if (req.method === 'GET' && pathname === '/api/stream') {
    const sid = (url.searchParams.get('sessionId') || '').trim();
    if (sid) {
      activeSessions.set(sid, Date.now());
    }
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    });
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
    try {
      const body = await readJsonBody(req);
      const sessionId = String(body.sessionId || '').trim().slice(0, 80);
      const refCode = String(body.ref || '').trim().toUpperCase().slice(0, 32);
      await dbRecordVisit({ sessionId, refCode });
      broadcastStats();
      return sendJson(res, 200, getStatsSnapshot());
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Bad request' });
    }
  }

  if (req.method === 'GET' && pathname === '/api/waitlist/me') {
    const code = (url.searchParams.get('code') || '').trim().toUpperCase();
    const email = (url.searchParams.get('email') || '').trim().toLowerCase();
    const found = state.entries.find(
      (e) => (code && e.code === code) || (email && e.email === email),
    );
    if (!found) {
      return sendJson(res, 404, { error: 'Waitlist entry not found' });
    }
    return sendJson(res, 200, {
      entry: sanitizeEntry(found),
      stats: getStatsSnapshot(),
    });
  }

  if (req.method === 'POST' && pathname === '/api/waitlist/join') {
    try {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const name = String(body.name || '').trim().slice(0, 80);
      const country = String(body.country || '').trim().slice(0, 80);
      const ageRaw = body.age === undefined || body.age === null ? '' : String(body.age).trim();
      const ageNum = Number.parseInt(ageRaw, 10);
      const dream = String(body.dream || '').trim().slice(0, 280);
      const refCode = String(body.ref || '').trim().toUpperCase().slice(0, 32);

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
        return sendJson(res, 400, { error: 'Please enter a valid email address.' });
      }
      if (!country) {
        return sendJson(res, 400, { error: 'Please enter your country.' });
      }
      if (!ageRaw || !Number.isFinite(ageNum) || ageNum < 13 || ageNum > 120) {
        return sendJson(res, 400, { error: 'Please enter a valid age (13–120).' });
      }

      const existing = state.entries.find((e) => e.email === email);
      if (existing) {
        return sendJson(res, 200, {
          alreadyJoined: true,
          entry: sanitizeEntry(existing),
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

      return sendJson(res, 201, {
        alreadyJoined: false,
        entry: sanitizeEntry(entry),
        stats: getStatsSnapshot(),
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Could not join waitlist' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/waitlist/share') {
    try {
      const body = await readJsonBody(req);
      const code = String(body.code || '').trim().toUpperCase();
      const channel = String(body.channel || 'copy').trim().toLowerCase().slice(0, 24);
      const entry = state.entries.find((e) => e.code === code);
      if (!entry) {
        return sendJson(res, 404, { error: 'Join the waitlist first to earn rank boosts.' });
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

      return sendJson(res, 200, {
        boostedBy,
        entry: sanitizeEntry(entry),
        stats: getStatsSnapshot(),
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Share update failed' });
    }
  }

  if (req.method === 'GET' && pathname === '/api/admin/entries') {
    const auth = checkAdminAuth(req, url);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }
    const entries = state.entries
      .map(sanitizeAdminEntry)
      .sort((a, b) => a.position - b.position || b.createdAt.localeCompare(a.createdAt));
    return sendJson(res, 200, {
      stats: getStatsSnapshot(),
      total: entries.length,
      entries,
    });
  }

  if (req.method === 'POST' && pathname === '/api/admin/import') {
    const auth = checkAdminAuth(req, url);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
    }
    try {
      const body = await readJsonBody(req);
      const list = Array.isArray(body.entries) ? body.entries : [];
      let imported = 0;
      for (const raw of list) {
        const email = String(raw.email || '').trim().toLowerCase();
        if (!email || state.entries.some((e) => e.email === email)) continue;
        const entry = {
          id: String(raw.id || randomBytes(8).toString('hex')),
          name: String(raw.name || email.split('@')[0]).slice(0, 80),
          email,
          country: String(raw.country || '').slice(0, 80),
          age: raw.age === null || raw.age === undefined ? null : Number(raw.age),
          dream: String(raw.dream || '').slice(0, 280),
          code: String(raw.code || makeCode()).toUpperCase(),
          referredBy: raw.referredBy ? String(raw.referredBy).toUpperCase() : null,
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
      return sendJson(res, 200, { imported, stats: getStatsSnapshot() });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Import failed' });
    }
  }

  if (req.method === 'GET' && pathname === '/api/admin/export.csv') {
    const auth = checkAdminAuth(req, url);
    if (!auth.ok) {
      return sendJson(res, auth.status, { error: auth.error });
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
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="dove-waitlist-registrations.csv"',
      'Cache-Control': 'no-store',
    });
    return res.end(csv);
  }

  // Static files
  if (req.method === 'GET' || req.method === 'HEAD') {
    if (pathname === '/' || pathname === '/index.html') {
      const indexPath = join(PUBLIC_DIR, 'index.html');
      if (existsSync(indexPath)) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache',
          'X-Robots-Tag': 'index, follow',
        });
        if (req.method === 'HEAD') return res.end();
        return res.end(renderIndexHtml(publicOrigin));
      }
    }

    const cleanRel =
      pathname === '/admin' || pathname === '/admin/' ? '/admin.html' : pathname;
    const candidate = resolve(join(PUBLIC_DIR, cleanRel));
    if (candidate.startsWith(PUBLIC_DIR) && existsSync(candidate)) {
      const ext = extname(candidate).toLowerCase();
      const headers = {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400',
      };
      if (cleanRel === '/admin.html') {
        headers['X-Robots-Tag'] = 'noindex, nofollow';
      }
      res.writeHead(200, headers);
      if (req.method === 'HEAD') return res.end();
      return res.end(readFileSync(candidate));
    }

    const indexPath = join(PUBLIC_DIR, 'index.html');
    if (existsSync(indexPath)) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Robots-Tag': 'index, follow',
      });
      if (req.method === 'HEAD') return res.end();
      return res.end(renderIndexHtml(publicOrigin));
    }
  }

  sendJson(res, 404, { error: 'Not found' });
});

initStorage()
  .then(() => {
    server.listen(PORT, HOST, () => {
      console.log(`Dove Waitlist running on http://${HOST}:${PORT} (storage=${pool ? 'postgres' : 'file'})`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize waitlist storage:', err);
    process.exit(1);
  });
