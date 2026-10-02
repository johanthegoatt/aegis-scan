// GET /api/scan?site=example.com&group=connection|page|email|contact
// Runs one group of checks and returns { site, group, findings, passed, facts }.
import { GROUPS, runGroup } from '../lib/checks.js';
import { normalizeTarget, ScanError } from '../lib/net.js';

const WINDOW_MS = 60_000;
const LIMIT_PER_WINDOW = 40; // ten full scans a minute per address
const CACHE_MS = 10 * 60_000;

const hits = new Map();
const cache = new Map();

function clientIp(req) {
  const fwd = req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || '';
  return String(fwd).split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';
}

function rateLimited(ip, now) {
  const recent = (hits.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) hits.clear();
  return recent.length > LIMIT_PER_WINDOW;
}

function send(res, status, body, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', status >= 400 ? 'application/problem+json' : 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(JSON.stringify(body));
}

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return send(res, 405, { title: 'Method not allowed', status: 405 }, { Allow: 'GET' });
  }
  const now = Date.now();
  if (rateLimited(clientIp(req), now)) {
    return send(res, 429, { title: 'Too many scans', status: 429, detail: 'Wait a minute, then try again.' }, { 'Retry-After': '60' });
  }

  const params = new URL(req.url, 'http://localhost').searchParams;
  const group = params.get('group') || '';
  try {
    if (!GROUPS.includes(group)) throw new ScanError(400, 'Unknown check', `Use one of: ${GROUPS.join(', ')}.`);
    const site = normalizeTarget(params.get('site'));
    const key = `${group}:${site}`;
    const hit = cache.get(key);
    if (hit && now - hit.at < CACHE_MS) return send(res, 200, hit.body);

    const result = await runGroup(group, site);
    const body = { site, group, checkedAt: new Date(now).toISOString(), ...result };
    cache.set(key, { at: now, body });
    if (cache.size > 2000) cache.delete(cache.keys().next().value);
    return send(res, 200, body);
  } catch (err) {
    if (err instanceof ScanError) {
      return send(res, err.status, { title: err.title, status: err.status, detail: err.message });
    }
    console.error(JSON.stringify({ event: 'scan_failed', group, code: err.code, message: err.message }));
    return send(res, 500, { title: 'Check failed', status: 500, detail: 'Something went wrong running this check. Try again.' });
  }
}
