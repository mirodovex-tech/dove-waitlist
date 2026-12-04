import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const BASE_WAITLIST_COUNT = 5676;
const ADMIN_KEY = (process.env.ADMIN_KEY || '').trim();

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
  '.json': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon',
};

function loadState() {
  try {
    if (existsSync(DATA_FILE)) {
      const parsed = JSON.parse(readFileSync(DATA_FILE, 'utf8'));
      return {
        totalVisits: Number(parsed.totalVisits || 0),
        entries: Array.isArray(parsed.entries) ? parsed.entries : [],
        countedSessions: Array.isArray(parsed.countedSessions) ? parsed.countedSessions.slice(-2000) : [],
        refClickKeys: Array.isArray(parsed.refClickKeys) ? parsed.refClickKeys.slice(-5000) : [],
      };
    }
  } catch {
    // Fall back to clean initial state
  }
  return {
    totalVisits: 0,
    entries: [],
    countedSessions: [],
    refClickKeys: [],
  };
}

const state = loadState();
const activeSessions = new Map(); // sessionId -> lastSeenMs
const sseClients = new Set();

function persistState() {
  try {
    writeFileSync(
      DATA_FILE,
      JSON.stringify(
        {
          totalVisits: state.totalVisits,
          entries: state.entries,
          countedSessions: state.countedSessions.slice(-2000),
          refClickKeys: state.refClickKeys.slice(-5000),
        },
        null,
        2,
      ),
    );
  } catch (err) {
    console.error('Failed to persist waitlist data:', err);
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
      if (body.length > 64_000) {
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

const server = createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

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
      let changed = false;

      if (sessionId) {
        activeSessions.set(sessionId, Date.now());
        if (!state.countedSessions.includes(sessionId)) {
          state.countedSessions.push(sessionId);
          state.totalVisits += 1;
          changed = true;
        }
      } else {
        state.totalVisits += 1;
        changed = true;
      }

      if (refCode && sessionId) {
        const clickKey = `${refCode}:${sessionId}`;
        if (!state.refClickKeys.includes(clickKey)) {
          const referrer = state.entries.find((e) => e.code === refCode);
          if (referrer) {
            state.refClickKeys.push(clickKey);
            referrer.linkClicks = Number(referrer.linkClicks || 0) + 1;
            referrer.boostSpots = Number(referrer.boostSpots || 0) + 5;
            changed = true;
          }
        }
      }

      if (changed) persistState();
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

      if (refCode) {
        const referrer = state.entries.find((e) => e.code === refCode);
        if (referrer) {
          entry.referredBy = referrer.code;
          referrer.referralsCount = Number(referrer.referralsCount || 0) + 1;
          referrer.boostSpots = Number(referrer.boostSpots || 0) + 25;
        }
      }

      state.entries.push(entry);
      persistState();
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

      persistState();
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
    const cleanRel =
      pathname === '/'
        ? '/index.html'
        : pathname === '/admin' || pathname === '/admin/'
          ? '/admin.html'
          : pathname;
    const candidate = resolve(join(PUBLIC_DIR, cleanRel));
    if (candidate.startsWith(PUBLIC_DIR) && existsSync(candidate)) {
      const ext = extname(candidate).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400',
      });
      if (req.method === 'HEAD') return res.end();
      return res.end(readFileSync(candidate));
    }

    // Fallback SPA index.html
    const indexPath = join(PUBLIC_DIR, 'index.html');
    if (existsSync(indexPath)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      if (req.method === 'HEAD') return res.end();
      return res.end(readFileSync(indexPath));
    }
  }

  sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, HOST, () => {
  console.log(`Dove Waitlist running on http://${HOST}:${PORT}`);
});
