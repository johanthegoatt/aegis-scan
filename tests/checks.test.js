import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeConnection, analyzeContact, analyzeEmail, analyzePage,
  findJqueryVersions, findMixedContent, parseCookies,
} from '../lib/checks.js';

const ids = (r) => r.findings.map((f) => f.id).sort();
const level = (r, id) => r.findings.find((f) => f.id === id)?.level;

const NOW = Date.parse('2026-10-02T00:00:00Z');
const goodTls = { protocol: 'TLSv1.3', authorized: true, authorizationError: null, validTo: '2027-01-01T00:00:00.000Z', issuer: "Let's Encrypt" };

test('connection: healthy site passes', () => {
  const r = analyzeConnection({ host: 'a.com', tlsInfo: goodTls, httpResult: { status: 301, headers: { location: 'https://a.com/' } }, now: NOW });
  assert.deepEqual(r.findings, []);
  assert.equal(r.facts.protocol, 'TLSv1.3');
  assert.equal(r.facts.certificateDaysLeft, 91);
});

test('connection: no HTTPS at all is urgent and stops further checks', () => {
  const r = analyzeConnection({ host: 'a.com', tlsError: 'ECONNREFUSED', now: NOW });
  assert.deepEqual(ids(r), ['no-https']);
  assert.equal(level(r, 'no-https'), 'now');
});

test('connection: expiry thresholds, untrusted cert, old TLS, missing redirect', () => {
  const soon = analyzeConnection({ host: 'a.com', tlsInfo: { ...goodTls, validTo: '2026-10-22T00:00:00Z' }, httpError: new Error('refused'), now: NOW });
  assert.equal(level(soon, 'cert-expiring'), 'soon');
  const urgent = analyzeConnection({ host: 'a.com', tlsInfo: { ...goodTls, validTo: '2026-10-08T00:00:00Z' }, httpError: new Error('x'), now: NOW });
  assert.equal(level(urgent, 'cert-expiring'), 'now');
  const expired = analyzeConnection({ host: 'a.com', tlsInfo: { ...goodTls, validTo: '2026-09-01T00:00:00Z' }, httpError: new Error('x'), now: NOW });
  assert.equal(level(expired, 'cert-expired'), 'now');
  const bad = analyzeConnection({
    host: 'a.com',
    tlsInfo: { ...goodTls, authorized: false, authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT', protocol: 'TLSv1.1' },
    httpResult: { status: 200, headers: {} },
    now: NOW,
  });
  assert.deepEqual(ids(bad), ['cert-untrusted', 'no-redirect', 'old-tls']);
});

const secureHeaders = {
  'content-security-policy': "default-src 'self'; base-uri 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
  server: 'nginx',
  'set-cookie': ['sid=1; Path=/; Secure; HttpOnly; SameSite=Lax'],
};
const page = (headers, body = '<html></html>', url = 'https://a.com/') => ({ url, status: 200, headers, body });

test('page: well configured site has no findings', () => {
  const r = analyzePage({ host: 'a.com', page: page(secureHeaders) });
  assert.deepEqual(r.findings, []);
  assert.ok(r.passed.length >= 7);
});

test('page: bare site flags every header', () => {
  const r = analyzePage({ host: 'a.com', page: page({ server: 'Apache/2.4.41 (Ubuntu)', 'x-powered-by': 'PHP/7.4.3' }) });
  assert.deepEqual(ids(r), ['coop', 'csp', 'framing', 'hsts', 'nosniff', 'permissions-policy', 'referrer', 'version-leak']);
});

test('page: short HSTS is a "later" finding and HSTS is ignored on plain http', () => {
  const short = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'strict-transport-security': 'max-age=86400' }) });
  assert.equal(level(short, 'hsts'), 'later');
  assert.match(short.findings[0].why, /1 day\./);
  const plain = analyzePage({ host: 'a.com', page: page({}, '', 'http://a.com/') });
  assert.ok(!ids(plain).includes('hsts'));
});

test('page: cookie flags', () => {
  const r = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'set-cookie': ['session_id=x; Path=/', 'theme=dark; Secure; SameSite=Lax'] }) });
  assert.equal(level(r, 'cookies'), 'soon');
  assert.match(r.findings.find((f) => f.id === 'cookies').detail, /^session_id/);
  assert.equal(level(r, 'samesite'), 'later');
  assert.deepEqual(parseCookies('a=1; HttpOnly'),
    [{ name: 'a', secure: false, httpOnly: true, sameSite: false, sameSiteValue: '' }]);
});

test('page: SameSite=None without Secure is an urgent cookie finding', () => {
  const r = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'set-cookie': ['sid=1; Path=/; HttpOnly; SameSite=None'] }) });
  assert.equal(level(r, 'samesite-none'), 'now');
  assert.match(r.findings.find((f) => f.id === 'samesite-none').detail, /^sid/);
  // With Secure added, the finding goes away.
  const ok = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'set-cookie': ['sid=1; Path=/; Secure; HttpOnly; SameSite=None'] }) });
  assert.equal(level(ok, 'samesite-none'), undefined);
});

test('page: missing Permissions-Policy is flagged, present one passes', () => {
  const missing = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'permissions-policy': undefined }) });
  assert.equal(level(missing, 'permissions-policy'), 'later');
  const present = analyzePage({ host: 'a.com', page: page(secureHeaders) });
  assert.equal(level(present, 'permissions-policy'), undefined);
  assert.ok(present.passed.includes('Permissions-Policy is set'));
});

test('page: a CSP that allows unsafe-inline is flagged, a clean one passes', () => {
  const weak = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'" }) });
  assert.equal(level(weak, 'csp-weak'), 'later');
  assert.match(weak.findings.find((f) => f.id === 'csp-weak').why, /unsafe-inline/);
  const clean = analyzePage({ host: 'a.com', page: page(secureHeaders) });
  assert.equal(level(clean, 'csp-weak'), undefined);
  assert.ok(clean.passed.includes('Content-Security-Policy is set'));
});

test('parseCookies captures the SameSite value', () => {
  assert.deepEqual(parseCookies('a=1; Secure; SameSite=None'),
    [{ name: 'a', secure: true, httpOnly: false, sameSite: true, sameSiteValue: 'none' }]);
});

test('jQuery version detection across common URL shapes', () => {
  const html = `
    <script src="/js/jquery-1.12.4.min.js"></script>
    <script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>
    <script src="https://ajax.googleapis.com/ajax/libs/jquery/2.2.4/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js"></script>
    <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.0"></script>
    <script src="/js/jquery-ui-1.10.0.min.js"></script>
    <script src="/js/jquery.js"></script>`;
  assert.deepEqual(findJqueryVersions(html).sort(), ['1.12.4', '2.2.4', '3.4.1', '3.6.0', '3.7.1']);
  const r = analyzePage({ host: 'a.com', page: page(secureHeaders, html) });
  assert.equal(level(r, 'jquery'), 'soon');
  assert.match(r.findings.find((f) => f.id === 'jquery').why, /1\.12\.4, 2\.2\.4, 3\.4\.1/);
});

test('generator tag with a version is flagged, without one it is not', () => {
  const wp = analyzePage({ host: 'a.com', page: page(secureHeaders, '<meta name="generator" content="WordPress 6.2.1">') });
  assert.equal(level(wp, 'generator'), 'later');
  const plain = analyzePage({ host: 'a.com', page: page(secureHeaders, '<meta name="generator" content="Hugo">') });
  assert.ok(!ids(plain).includes('generator'));
});

test('mixed content splits code from images and ignores non-stylesheet links', () => {
  const html = `<script src="http://cdn.x.com/a.js"></script><img src="http://x.com/i.png">
    <link rel="stylesheet" href="http://x.com/s.css"><link rel="canonical" href="http://a.com/"><a href="http://x.com">x</a>`;
  assert.deepEqual(findMixedContent(html), { active: ['http://cdn.x.com/a.js', 'http://x.com/s.css'], passive: ['http://x.com/i.png'] });
  const r = analyzePage({ host: 'a.com', page: page(secureHeaders, html) });
  assert.equal(level(r, 'mixed-active'), 'soon');
  assert.equal(level(r, 'mixed-passive'), 'later');
});

test('email records', () => {
  const none = analyzeEmail({ domain: 'a.com', txt: [], dmarcTxt: [] });
  assert.deepEqual(ids(none), ['dmarc', 'spf']);
  const weak = analyzeEmail({ domain: 'a.com', txt: ['v=spf1 +all'], dmarcTxt: ['v=DMARC1; p=none'] });
  assert.equal(level(weak, 'spf'), 'soon');
  assert.match(weak.findings.find((f) => f.id === 'dmarc').title, /only watches/);
  const good = analyzeEmail({ domain: 'a.com', txt: ['google-site-verification=x', 'v=spf1 include:_spf.google.com ~all'], dmarcTxt: ['v=DMARC1; p=reject'] });
  assert.deepEqual(good.findings, []);
});

test('security.txt must be a real text file with a Contact line', () => {
  assert.deepEqual(analyzeContact({ host: 'a.com', res: { status: 200, body: 'Contact: mailto:s@a.com\n' } }).findings, []);
  assert.equal(analyzeContact({ host: 'a.com', res: { status: 200, body: '<html>Contact: soft 404</html>' } }).findings.length, 1);
  assert.equal(analyzeContact({ host: 'a.com', res: null }).findings.length, 1);
});

test('connection: a timed-out plain HTTP request is neither a pass nor a finding', () => {
  const timeout = analyzeConnection({ host: 'a.com', tlsInfo: goodTls, httpError: { code: 'ETIMEDOUT' }, now: NOW });
  assert.deepEqual(timeout.findings, []);
  assert.ok(!timeout.passed.some((p) => /not served/.test(p)));
  const refused = analyzeConnection({ host: 'a.com', tlsInfo: goodTls, httpError: { code: 'ECONNREFUSED' }, now: NOW });
  assert.ok(refused.passed.some((p) => /not served/.test(p)));
});

test('page: missing Cross-Origin-Opener-Policy is a "later" finding', () => {
  const r = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'cross-origin-opener-policy': undefined }) });
  assert.equal(level(r, 'coop'), 'later');
  // With COOP set, the finding goes away and it is listed as passed.
  const ok = analyzePage({ host: 'a.com', page: page(secureHeaders) });
  assert.equal(level(ok, 'coop'), undefined);
  assert.ok(ok.passed.some((p) => /isolated/i.test(p)));
});

test('page: a script-controlling CSP without base-uri is flagged', () => {
  const r = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" }) });
  assert.equal(level(r, 'csp-hardening'), 'later');
  assert.match(r.findings.find((f) => f.id === 'csp-hardening').why, /base-uri/);
  // A policy that only restricts framing does not control scripts, so no gap note.
  const framingOnly = analyzePage({ host: 'a.com', page: page({ ...secureHeaders, 'content-security-policy': "frame-ancestors 'none'" }) });
  assert.equal(level(framingOnly, 'csp-hardening'), undefined);
});
