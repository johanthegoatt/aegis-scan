// The scanner's checks. Each group gathers facts over the network and hands
// them to a pure analyze* function, which is what the tests exercise.
import { fetchFollowing, inspectTls, request, resolveTxt, ScanError } from './net.js';

export const GROUPS = ['connection', 'page', 'email', 'contact'];

const DAY = 86_400_000;

function finding(id, level, title, why, fix, detail = '') {
  return { id, level, title, why, fix, detail };
}

function headerValue(headers, name) {
  const v = headers[name];
  return Array.isArray(v) ? v.join(', ') : (v ?? '');
}

/* ---------- connection: HTTPS, certificate, HTTP redirect ---------- */

export function analyzeConnection({ host, tlsInfo, tlsError, httpResult, httpError, now = Date.now() }) {
  const findings = [];
  const passed = [];
  const facts = {};

  if (tlsError) {
    findings.push(finding('no-https', 'now', 'Site does not load securely',
      'Visitors cannot reach this site over an encrypted connection, so anything they send can be read on the way.',
      'Turn on HTTPS with your hosting provider. Most hosts offer free certificates from Let\'s Encrypt.',
      `Connecting to ${host}:443 failed (${tlsError}).`));
    return { findings, passed, facts };
  }

  facts.protocol = tlsInfo.protocol;
  facts.issuer = tlsInfo.issuer;
  facts.certificateExpires = tlsInfo.validTo;

  if (!tlsInfo.authorized) {
    findings.push(finding('cert-untrusted', 'now', 'Certificate is not trusted',
      'Browsers show a full-page warning before your site loads, and most visitors leave.',
      'Install a certificate issued for this exact domain, including the intermediate certificates your host provides.',
      `TLS error: ${tlsInfo.authorizationError}`));
  } else {
    passed.push('Certificate is trusted');
  }

  if (tlsInfo.validTo) {
    const days = Math.floor((new Date(tlsInfo.validTo).getTime() - now) / DAY);
    facts.certificateDaysLeft = days;
    if (days < 0) {
      findings.push(finding('cert-expired', 'now', 'Certificate has expired',
        'Browsers block the site with a security warning until the certificate is renewed.',
        'Renew the certificate now and turn on automatic renewal.',
        `Expired on ${tlsInfo.validTo.slice(0, 10)}.`));
    } else if (days < 14) {
      findings.push(finding('cert-expiring', 'now', `Certificate expires in ${days} days`,
        'When it expires, browsers will block the site with a security warning.',
        'Renew the certificate and turn on automatic renewal so this does not come back.',
        `Valid until ${tlsInfo.validTo.slice(0, 10)}.`));
    } else if (days < 30) {
      findings.push(finding('cert-expiring', 'soon', `Certificate expires in ${days} days`,
        'When it expires, browsers will block the site with a security warning.',
        'Check that automatic renewal is turned on for this certificate.',
        `Valid until ${tlsInfo.validTo.slice(0, 10)}.`));
    } else {
      passed.push('Certificate is not close to expiring');
    }
  }

  if (tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1') {
    findings.push(finding('old-tls', 'soon', 'Connection uses an outdated encryption version',
      `The server chose ${tlsInfo.protocol}, which browsers no longer consider safe.`,
      'Enable TLS 1.2 and TLS 1.3 on your server and turn the older versions off.',
      'nginx: ssl_protocols TLSv1.2 TLSv1.3;'));
  } else if (tlsInfo.protocol) {
    passed.push(`Modern encryption (${tlsInfo.protocol.replace('TLSv', 'TLS ')})`);
  }

  if (httpError) {
    // Only a refused connection proves plain HTTP is off; a timeout proves nothing.
    if (httpError.code === 'ECONNREFUSED') passed.push('Unencrypted version of the site is not served');
  } else if (httpResult) {
    const location = headerValue(httpResult.headers, 'location');
    const redirects = httpResult.status >= 300 && httpResult.status < 400 && /^https:\/\//i.test(location);
    if (redirects) {
      passed.push('Unencrypted visits are sent to HTTPS');
    } else {
      findings.push(finding('no-redirect', 'soon', 'Unencrypted version of the site is still reachable',
        `Visiting http://${host} loads the page without encryption instead of switching to HTTPS.`,
        'Redirect every http:// request to the https:// address with a permanent (301) redirect.',
        'nginx:\nserver {\n    listen 80;\n    return 301 https://$host$request_uri;\n}'));
    }
  }

  return { findings, passed, facts };
}

async function runConnection(host) {
  const [tls, plain] = await Promise.allSettled([
    inspectTls(host),
    request(`http://${host}/`, { method: 'GET', maxBytes: 4096 }),
  ]);
  if (tls.status === 'rejected') rethrowLookup(tls.reason, host);
  return analyzeConnection({
    host,
    tlsInfo: tls.status === 'fulfilled' ? tls.value : null,
    tlsError: tls.status === 'rejected' ? (tls.reason?.code || tls.reason?.message || 'failed') : null,
    httpResult: plain.status === 'fulfilled' ? plain.value : null,
    httpError: plain.status === 'rejected' ? plain.reason : null,
  });
}

/* ---------- page: headers, cookies, software, mixed content ---------- */

function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

export function findJqueryVersions(html) {
  const versions = new Set();
  const srcs = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)/gi)].map((m) => m[1]);
  for (const src of srcs) {
    if (!/jquery/i.test(src) || /jquery[-.]?(ui|migrate|mobile|validate|form|cookie)/i.test(src)) continue;
    const m = src.match(/jquery[-.@/]?v?(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i)
      || src.match(/\/jquery\/(\d+\.\d+(?:\.\d+)?)\//i)
      || src.match(/jquery(?:\.min)?\.js\?ver=(\d+\.\d+(?:\.\d+)?)/i);
    if (m) versions.add(m[1]);
  }
  return [...versions];
}

export function findMixedContent(html) {
  const active = new Set();
  const passive = new Set();
  for (const m of html.matchAll(/<(script|iframe|img|link|audio|video|source)\b([^>]*)>/gi)) {
    const tag = m[1].toLowerCase();
    const attrs = m[2];
    const url = attrs.match(/\b(?:src|href)\s*=\s*["']?(http:\/\/[^"'\s>]+)/i)?.[1];
    if (!url) continue;
    if (tag === 'link' && !/stylesheet/i.test(attrs)) continue;
    if (tag === 'script' || tag === 'iframe' || tag === 'link') active.add(url);
    else passive.add(url);
  }
  return { active: [...active].slice(0, 5), passive: [...passive].slice(0, 5) };
}

export function parseCookies(setCookie) {
  const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return list.map((line) => {
    const [pair, ...attrs] = line.split(';');
    const name = pair.split('=')[0].trim();
    const lower = attrs.map((a) => a.trim().toLowerCase());
    const sameSiteAttr = lower.find((a) => a.startsWith('samesite='));
    return {
      name,
      secure: lower.includes('secure'),
      httpOnly: lower.includes('httponly'),
      sameSite: !!sameSiteAttr,
      sameSiteValue: sameSiteAttr ? sameSiteAttr.slice('samesite='.length).trim() : '',
    };
  }).filter((c) => c.name);
}

const SESSION_COOKIE = /sess|sid|auth|token|login|jwt|remember/i;

export function analyzePage({ host, page }) {
  const findings = [];
  const passed = [];
  const h = page.headers;
  const https = page.url.startsWith('https://');
  const facts = { finalUrl: page.url, status: page.status };

  // Content-Security-Policy
  const csp = headerValue(h, 'content-security-policy');
  if (!csp) {
    findings.push(finding('csp', 'soon', 'No protection against injected scripts',
      'Browsers are not told which scripts may run, so a single bug could let someone run their own code on your pages.',
      'Add a Content-Security-Policy header. Start strict and loosen it only for sources you actually load.',
      "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'self'"));
  } else {
    // A policy that still allows 'unsafe-inline' or 'unsafe-eval' in its script
    // source lets injected inline scripts run, which is most of what CSP is for.
    const cspLower = csp.toLowerCase();
    const weak = [];
    if (cspLower.includes("'unsafe-inline'")) weak.push("'unsafe-inline'");
    if (cspLower.includes("'unsafe-eval'")) weak.push("'unsafe-eval'");
    if (weak.length) {
      findings.push(finding('csp-weak', 'later', 'Script protection is weakened',
        `The Content-Security-Policy still allows ${weak.join(' and ')}, which lets inline or generated scripts run and is most of what an attacker needs.`,
        "Drop 'unsafe-inline' and 'unsafe-eval'. Move inline scripts to files, or allow them with a per-response nonce or hash.",
        csp));
    } else {
      // Even a policy with no unsafe-* has two gaps worth closing once it controls
      // scripts. base-uri has no fallback, so a missing one lets an injected <base>
      // tag point relative script URLs elsewhere and slip past a nonce. object-src
      // falls back to default-src, so it only matters when neither is locked down.
      const controlsScripts = /(^|;)\s*(default-src|script-src)/i.test(csp);
      const gaps = [];
      if (controlsScripts && !/(^|;)\s*base-uri/i.test(csp)) gaps.push('base-uri');
      if (controlsScripts && !/(^|;)\s*object-src/i.test(csp) && !/(^|;)\s*default-src/i.test(csp)) {
        gaps.push("object-src 'none'");
      }
      if (gaps.length) {
        findings.push(finding('csp-hardening', 'later', 'Content-Security-Policy has a gap worth closing',
          `The policy controls scripts but is missing ${gaps.join(' and ')}. A missing base-uri lets an injected <base> tag point relative script URLs at another site and slip past a nonce; object-src left open lets a plugin element run code.`,
          "Add base-uri 'self' (or 'none') and object-src 'none' to the policy.",
          csp));
      } else {
        passed.push('Content-Security-Policy is set');
      }
    }
  }

  // Strict-Transport-Security
  if (https) {
    const hsts = headerValue(h, 'strict-transport-security');
    const maxAge = Number(hsts.match(/max-age\s*=\s*"?(\d+)/i)?.[1] ?? NaN);
    if (!hsts) {
      findings.push(finding('hsts', 'soon', 'Browsers are not told to always use HTTPS',
        'Without HSTS, a visitor on public Wi-Fi can be quietly moved to an unencrypted copy of your site.',
        'Send the Strict-Transport-Security header once HTTPS works everywhere on the domain.',
        'Strict-Transport-Security: max-age=31536000; includeSubDomains'));
    } else if (!(maxAge >= 15_552_000)) {
      const days = Number.isFinite(maxAge) ? Math.round(maxAge / 86400) : 0;
      findings.push(finding('hsts', 'later', 'Secure connection is only enforced briefly',
        `Browsers are told to insist on HTTPS for ${days} day${days === 1 ? '' : 's'}. Six months is the usual minimum.`,
        'Raise max-age to one year.',
        `Current: Strict-Transport-Security: ${hsts}\nSuggested: Strict-Transport-Security: max-age=31536000; includeSubDomains`));
    } else {
      passed.push('HTTPS is enforced with HSTS');
    }
  }

  // Clickjacking
  const xfo = headerValue(h, 'x-frame-options');
  if (!xfo && !/frame-ancestors/i.test(csp)) {
    findings.push(finding('framing', 'later', 'Other sites can embed your pages',
      'A hostile site could show your page inside a hidden frame and trick visitors into clicking buttons on it.',
      'Block framing with frame-ancestors in your Content-Security-Policy, or with X-Frame-Options.',
      "Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: SAMEORIGIN"));
  } else {
    passed.push('Framing by other sites is restricted');
  }

  // MIME sniffing
  if (headerValue(h, 'x-content-type-options').toLowerCase() !== 'nosniff') {
    findings.push(finding('nosniff', 'later', 'Browsers may guess file types',
      'Without nosniff, a browser can treat an uploaded file as a script and run it.',
      'Send X-Content-Type-Options: nosniff on every response.',
      'X-Content-Type-Options: nosniff'));
  } else {
    passed.push('File type guessing is turned off');
  }

  // Referrer-Policy
  if (!headerValue(h, 'referrer-policy')) {
    findings.push(finding('referrer', 'later', 'Page addresses can leak to other sites',
      'Full page addresses, including anything in them after a "?", may be passed to sites your visitors click through to.',
      'Add a Referrer-Policy header.',
      'Referrer-Policy: strict-origin-when-cross-origin'));
  } else {
    passed.push('Referrer-Policy is set');
  }

  // Version disclosure
  const server = headerValue(h, 'server');
  const poweredBy = headerValue(h, 'x-powered-by');
  const leaks = [];
  if (/\d/.test(server)) leaks.push(`Server: ${server}`);
  if (poweredBy) leaks.push(`X-Powered-By: ${poweredBy}`);
  if (leaks.length) {
    findings.push(finding('version-leak', 'later', 'Server reveals what software it runs',
      'Exact software names and versions make known weaknesses easier to look up.',
      'Hide version details in your server and framework settings.',
      `Found:\n${leaks.join('\n')}\n\nnginx: server_tokens off;\nExpress: app.disable('x-powered-by');\nPHP: expose_php = Off`));
  } else {
    passed.push('Server software version is hidden');
  }

  // Cookies
  const cookies = parseCookies(h['set-cookie']);
  if (cookies.length) {
    const insecure = https ? cookies.filter((c) => !c.secure).map((c) => c.name) : [];
    const scriptReadable = cookies.filter((c) => !c.httpOnly && SESSION_COOKIE.test(c.name)).map((c) => c.name);
    const noSameSite = cookies.filter((c) => !c.sameSite).map((c) => c.name);
    // SameSite=None has to come with Secure or the browser drops the cookie
    // outright, so the feature that needs it silently breaks.
    const noneWithoutSecure = cookies
      .filter((c) => c.sameSiteValue === 'none' && !c.secure).map((c) => c.name);
    if (noneWithoutSecure.length) {
      findings.push(finding('samesite-none', 'now', `Cookie${noneWithoutSecure.length > 1 ? 's' : ''} set with SameSite=None but no Secure`,
        'Browsers reject a SameSite=None cookie that is not also marked Secure, so the cookie is never stored and whatever needed it quietly stops working.',
        'Add Secure to every cookie that uses SameSite=None.',
        `${noneWithoutSecure.join(', ')}\n\nSet-Cookie: name=value; Path=/; Secure; HttpOnly; SameSite=None`));
    }
    if (insecure.length || scriptReadable.length) {
      const names = [...new Set([...insecure, ...scriptReadable])];
      findings.push(finding('cookies', 'soon', `Cookie${names.length > 1 ? 's' : ''} not fully protected`,
        'Cookies without the Secure flag can travel unencrypted, and session cookies without HttpOnly can be read by any script on the page.',
        'Set Secure on every cookie, and HttpOnly on any cookie that keeps someone signed in.',
        `${names.join(', ')}\n\nSet-Cookie: name=value; Path=/; Secure; HttpOnly; SameSite=Lax`));
    }
    if (noSameSite.length) {
      findings.push(finding('samesite', 'later', 'Cookies have no SameSite setting',
        'SameSite limits when cookies are sent from other sites, which helps block cross-site request forgery.',
        'Add SameSite=Lax to cookies unless they must work inside other sites.',
        `${noSameSite.join(', ')}\n\nSet-Cookie: name=value; Path=/; Secure; HttpOnly; SameSite=Lax`));
    }
    if (!insecure.length && !scriptReadable.length && !noSameSite.length && !noneWithoutSecure.length) passed.push('Cookies are protected');
  } else {
    passed.push('No cookies set on the homepage');
  }

  // Permissions-Policy: without it, a page (or anything injected into it) can
  // reach for powerful browser features like the camera, microphone and location.
  if (!headerValue(h, 'permissions-policy')) {
    findings.push(finding('permissions-policy', 'later', 'Powerful browser features are not locked down',
      'Permissions-Policy lets a site switch off features it never uses, such as the camera, microphone and location, so injected or embedded code cannot reach for them.',
      'Add a Permissions-Policy header that turns off what the site does not need.',
      'Permissions-Policy: camera=(), microphone=(), geolocation=()'));
  } else {
    passed.push('Permissions-Policy is set');
  }

  // Cross-Origin-Opener-Policy: when another site opens your page in a tab or
  // popup, it keeps a window handle back to it unless you say otherwise, which has
  // been used to probe or steer the opened page. same-origin cuts that link.
  if (!headerValue(h, 'cross-origin-opener-policy')) {
    findings.push(finding('coop', 'later', 'A page opened from another site is not isolated',
      'When another site opens one of your pages in a new tab or popup, it keeps a handle to that window unless you say otherwise, which has been used to probe or redirect the page it opened.',
      'Add Cross-Origin-Opener-Policy: same-origin so a page opened from elsewhere is cut off from whatever opened it.',
      'Cross-Origin-Opener-Policy: same-origin'));
  } else {
    passed.push('Pages opened from other sites are isolated');
  }

  // Outdated jQuery
  const jq = findJqueryVersions(page.body);
  const oldJq = jq.filter((v) => compareVersions(v, '3.5.0') < 0);
  if (oldJq.length) {
    findings.push(finding('jquery', 'soon', 'Outdated code library in use',
      `This site loads jQuery ${oldJq.join(', ')}. Versions before 3.5.0 have publicly known cross-site scripting weaknesses.`,
      'Update to the latest jQuery 3.x and check that your pages still behave.',
      `Found jQuery ${oldJq.join(', ')}\nnpm install jquery@^3.7.1`));
  } else if (jq.length) {
    passed.push(`jQuery ${jq.join(', ')} is current`);
  }

  // CMS version in a generator tag
  const generator = page.body.match(/<meta\b[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']/i)?.[1]
    || page.body.match(/<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']/i)?.[1];
  if (generator && /\d/.test(generator)) {
    findings.push(finding('generator', 'later', 'Page shows which CMS version it runs',
      `The page announces "${generator}", which tells attackers which known weaknesses to try.`,
      'Remove the generator tag, and keep the CMS updated.',
      `<meta name="generator" content="${generator}">`));
  }

  // Mixed content
  if (https) {
    const mixed = findMixedContent(page.body);
    if (mixed.active.length) {
      findings.push(finding('mixed-active', 'soon', 'Secure page loads code over an insecure connection',
        'Scripts or styles loaded over http:// can be swapped in transit, and browsers usually block them, which breaks the page.',
        'Change these addresses to https://, or host the files yourself.',
        mixed.active.join('\n')));
    }
    if (mixed.passive.length) {
      findings.push(finding('mixed-passive', 'later', 'Secure page loads images over an insecure connection',
        'Images loaded over http:// can be swapped in transit, and browsers show the page as not fully secure.',
        'Change these addresses to https://.',
        mixed.passive.join('\n')));
    }
    if (!mixed.active.length && !mixed.passive.length) passed.push('Everything on the page loads securely');
  }

  return { findings, passed, facts };
}

async function runPage(host) {
  let page;
  try {
    page = await fetchFollowing(`https://${host}/`);
  } catch (err) {
    rethrowLookup(err, host);
    try {
      page = await fetchFollowing(`http://${host}/`);
    } catch (err2) {
      rethrowLookup(err2, host);
      throw new ScanError(502, 'Could not load the homepage', `The site did not respond (${err2.code || 'no response'}).`);
    }
  }
  return analyzePage({ host, page });
}

/* ---------- email: SPF and DMARC ---------- */

export function analyzeEmail({ domain, txt, dmarcTxt }) {
  const findings = [];
  const passed = [];
  const spf = txt.find((r) => /^v=spf1\b/i.test(r.trim()));
  const dmarc = dmarcTxt.find((r) => /^v=DMARC1\b/i.test(r.trim()));
  const facts = { spf: spf || null, dmarc: dmarc || null };

  if (!spf) {
    findings.push(finding('spf', 'later', 'No list of servers allowed to send your email',
      'Without an SPF record, mail providers cannot tell your real email apart from forgeries.',
      'Add an SPF TXT record listing the services that send mail for you. Your email provider documents the exact value.',
      `${domain}  TXT  "v=spf1 include:_spf.google.com ~all"\n(example for Google Workspace)`));
  } else if (/[+?]all\b/i.test(spf)) {
    findings.push(finding('spf', 'soon', 'SPF record lets anyone send as you',
      'The record ends in +all or ?all, which tells mail providers to accept email from any server.',
      'End the record with ~all or -all instead.',
      `Current: ${spf}`));
  } else {
    passed.push('SPF record is set');
  }

  if (!dmarc) {
    findings.push(finding('dmarc', 'later', 'Email can be spoofed in your name',
      'Without a DMARC record, mail providers have no rule for rejecting fake messages that claim to come from your domain.',
      'Add a DMARC record in your domain settings. Start in monitoring mode, then move to quarantine.',
      `_dmarc.${domain}  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@${domain}"`));
  } else if (/\bp\s*=\s*none\b/i.test(dmarc)) {
    findings.push(finding('dmarc', 'later', 'DMARC only watches, it does not block',
      'Your DMARC policy is set to none, so fake email using your domain is still delivered.',
      'Once the reports look clean, change the policy to quarantine or reject.',
      `Current: ${dmarc}\nNext step: p=quarantine`));
  } else {
    passed.push('DMARC blocks spoofed email');
  }

  return { findings, passed, facts };
}

async function runEmail(host) {
  const domain = host.replace(/^www\./, '');
  const [txt, dmarcTxt] = await Promise.all([resolveTxt(domain), resolveTxt(`_dmarc.${domain}`)]);
  return analyzeEmail({ domain, txt, dmarcTxt });
}

/* ---------- contact: security.txt ---------- */

export function analyzeContact({ host, res }) {
  const ok = res && res.status === 200 && /^\s*contact\s*:/im.test(res.body)
    && !/<html/i.test(res.body.slice(0, 500));
  if (ok) return { findings: [], passed: ['Security contact is published'], facts: {} };
  return {
    findings: [finding('security-txt', 'later', 'No security contact published',
      'People who find a problem on your site have no clear way to tell you, so reports get lost or go public.',
      'Publish a security.txt file with an email address for security reports.',
      `https://${host}/.well-known/security.txt\n\nContact: mailto:security@${host.replace(/^www\./, '')}\nExpires: ${new Date(Date.now() + 365 * DAY).toISOString().slice(0, 10)}T00:00:00Z`)],
    passed: [],
    facts: {},
  };
}

async function runContact(host) {
  let res = null;
  try {
    res = await fetchFollowing(`https://${host}/.well-known/security.txt`, { maxBytes: 32_000 });
  } catch (err) {
    rethrowLookup(err, host);
  }
  return analyzeContact({ host, res });
}

// DNS answers that end the whole scan rather than produce a finding.
function rethrowLookup(err, host) {
  if (err?.code === 'EPRIVATE') {
    throw new ScanError(422, 'Not a public website', `${host} points to a private network address, so it cannot be scanned.`);
  }
  if (err?.code === 'ENOTFOUND') {
    throw new ScanError(404, 'Website not found', `We could not find ${host}. Check the spelling.`);
  }
}

export async function runGroup(group, host) {
  switch (group) {
    case 'connection': return runConnection(host);
    case 'page': return runPage(host);
    case 'email': return runEmail(host);
    case 'contact': return runContact(host);
    default: throw new ScanError(400, 'Unknown check', `Use one of: ${GROUPS.join(', ')}.`);
  }
}
