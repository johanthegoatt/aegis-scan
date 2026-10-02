// Network access for the scanner. Every outbound connection goes through
// safeLookup, so a target can never point the scanner at a private address,
// including through a redirect or a DNS answer that changes between requests.
import dns from 'node:dns';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';

export class ScanError extends Error {
  constructor(status, title, detail) {
    super(detail);
    this.status = status;
    this.title = title;
  }
}

const USER_AGENT = 'Mozilla/5.0 (compatible; AegisScan/1.0; +https://aegis.johanthegoat.xyz)';
const HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

// Accepts what people type ("Example.com", "https://example.com/about") and
// returns a bare hostname, or throws a ScanError explaining what is wrong.
export function normalizeTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new ScanError(400, 'Enter a website', 'Type a web address such as example.com.');
  if (raw.length > 2048) throw new ScanError(400, 'Address too long', 'Web addresses are at most 2048 characters.');

  let url;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    throw new ScanError(400, 'Not a web address', 'Check the spelling. A web address looks like example.com.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScanError(400, 'Not a web address', 'Only http and https addresses can be scanned.');
  }
  if (url.username || url.password) {
    throw new ScanError(400, 'Remove the login details', 'Enter the address without a username or password.');
  }
  if (url.port) {
    throw new ScanError(400, 'Remove the port number', 'Aegis Scan checks the standard web ports only.');
  }
  const host = url.hostname.replace(/\.$/, '').toLowerCase();
  if (net.isIP(host) || host.startsWith('[')) {
    throw new ScanError(400, 'Use a domain name', 'Enter a domain such as example.com instead of an IP address.');
  }
  if (!HOST_RE.test(host) || /^\d+$/.test(host.split('.').pop())) {
    throw new ScanError(400, 'Not a web address', 'Check the spelling. A web address looks like example.com.');
  }
  if (host === 'localhost' || /\.(localhost|local|internal|home\.arpa|lan|test|invalid|example)$/.test(host)) {
    throw new ScanError(400, 'Not a public website', 'Aegis Scan only checks sites on the public internet.');
  }
  return host;
}

// Separate lists: Node's BlockList matches every IPv4 address against an IPv6
// ::ffff:0:0/96 entry, so mapped addresses are unwrapped by hand instead.
const blocked4 = new net.BlockList();
const blocked6 = new net.BlockList();
for (const [range, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked4.addSubnet(range, bits, 'ipv4');
for (const [range, bits] of [
  ['::', 128], ['::1', 128], ['64:ff9b::', 96], ['64:ff9b:1::', 48],
  ['100::', 64], ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7],
  ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
]) blocked6.addSubnet(range, bits, 'ipv6');

export function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family !== 6) return false;
  const mapped = address.toLowerCase().match(/^(?:0{0,4}:){0,5}:?ffff:(.+)$/);
  if (mapped) {
    const tail = mapped[1];
    if (net.isIP(tail) === 4) return isPublicAddress(tail);
    const hex = tail.split(':');
    if (hex.length === 2) {
      const n = (parseInt(hex[0], 16) << 16 >>> 0) + parseInt(hex[1], 16);
      return isPublicAddress([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'));
    }
    return false;
  }
  return !blocked6.check(address, 'ipv6');
}

// Drop-in replacement for dns.lookup. Refuses the whole host if any of its
// addresses is private, so a mixed answer cannot be used to reach inside.
export function safeLookup(hostname, options, callback) {
  if (typeof options === 'function') { callback = options; options = {}; }
  dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses.length || !addresses.every((a) => isPublicAddress(a.address))) {
      const e = new Error(`${hostname} does not resolve to a public address`);
      e.code = 'EPRIVATE';
      return callback(e);
    }
    // IPv4 first: serverless hosts often have no IPv6 route.
    const ordered = [...addresses].sort((a, b) => a.family - b.family);
    const wanted = options.family ? ordered.filter((a) => a.family === options.family) : ordered;
    const list = wanted.length ? wanted : ordered;
    if (options.all) return callback(null, list);
    return callback(null, list[0].address, list[0].family);
  });
}

// One HTTP(S) request, no redirects followed. Reads at most maxBytes of body.
export function request(urlString, { method = 'GET', timeoutMs = 6000, maxBytes = 1_000_000 } = {}) {
  const url = new URL(urlString);
  const lib = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(url, {
      method,
      lookup: safeLookup,
      autoSelectFamily: false,
      agent: false,
      headers: { 'User-Agent': USER_AGENT, Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5' },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      let size = 0;
      const done = () => resolve({
        url: url.href,
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.on('data', (chunk) => {
        if (method === 'HEAD') return;
        size += chunk.length;
        if (size > maxBytes) {
          chunks.push(chunk.subarray(0, chunk.length - (size - maxBytes)));
          res.destroy();
          done();
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', done);
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })), timeoutMs);
    req.on('close', () => clearTimeout(timer));
    req.on('timeout', () => req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

// Follows up to five redirects. Each hop goes back through safeLookup.
export async function fetchFollowing(urlString, opts = {}) {
  let current = urlString;
  const hops = [];
  for (let i = 0; i <= 5; i += 1) {
    const res = await request(current, opts);
    hops.push({ url: current, status: res.status });
    const location = res.headers.location;
    if (res.status >= 300 && res.status < 400 && location) {
      const next = new URL(location, current);
      if (next.protocol !== 'http:' && next.protocol !== 'https:') break;
      if (next.port && next.port !== '80' && next.port !== '443') break;
      next.hash = '';
      current = next.href;
      continue;
    }
    return { ...res, hops };
  }
  throw Object.assign(new Error('too many redirects'), { code: 'EREDIRECTS' });
}

// Opens a TLS connection to port 443 and reports what the server offered.
export function inspectTls(host, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port: 443,
      servername: host,
      lookup: safeLookup,
      autoSelectFamily: false,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    const timer = setTimeout(() => socket.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' })), timeoutMs);
    socket.once('secureConnect', () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate();
      resolve({
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        validTo: cert && cert.valid_to ? new Date(cert.valid_to).toISOString() : null,
        issuer: cert && cert.issuer ? (cert.issuer.O || cert.issuer.CN || null) : null,
      });
      socket.end();
    });
    socket.once('error', (err) => { clearTimeout(timer); reject(err); });
  });
}

export async function resolveTxt(name) {
  try {
    const records = await dns.promises.resolveTxt(name);
    return records.map((parts) => parts.join(''));
  } catch (err) {
    if (['ENODATA', 'ENOTFOUND', 'ESERVFAIL', 'NXDOMAIN'].includes(err.code)) return [];
    throw err;
  }
}
