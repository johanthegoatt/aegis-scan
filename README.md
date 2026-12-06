# Aegis Scan

A free, passive website security scanner. Live at https://aegis.johanthegoat.xyz.

Enter a domain and it checks:

- **Connection**: TLS version, certificate trust and expiry, and whether plain HTTP redirects to HTTPS.
- **Homepage**: Content-Security-Policy (whether it still allows `unsafe-inline`/`unsafe-eval`, and whether a script-controlling policy is missing `base-uri` or `object-src`, both of which can be used to slip past it), HSTS, framing protection, nosniff, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy (which keeps a page opened from another site cut off from its opener), server version leaks, cookie flags (including `SameSite=None` set without `Secure`, which browsers silently drop), outdated jQuery, CMS generator versions and mixed content.
- **Email**: SPF and DMARC TXT records.
- **Contact**: `/.well-known/security.txt`.

It only reads what a normal visitor's browser sees. It never logs in, submits forms or probes for hidden files.

## Layout

- `public/`: the static front end (no build step).
- `api/scan.js`: the one Vercel function. `GET /api/scan?site=<domain>&group=connection|page|email|contact`.
- `lib/net.js`: input validation and network access. Every connection resolves through `safeLookup`, which refuses private, loopback, link-local and metadata addresses, including after redirects.
- `lib/checks.js`: the checks. Network code gathers facts and pure `analyze*` functions turn them into findings.

## Run it

```
npm run dev      # http://localhost:5191, production headers, real API
npm test         # unit tests for validation, SSRF guard and every analyzer
```

No dependencies and no environment variables.

## Deploy

```
vercel deploy --prod --yes
```

Vercel project `aegis-scan`; domain `aegis.johanthegoat.xyz` (wildcard DNS already points `*.johanthegoat.xyz` at Vercel).

## Limits

- Rate limit: 40 check requests per minute per IP, kept in function memory, so it resets when an instance is recycled.
- Results are cached in function memory for 10 minutes per domain and check group.
