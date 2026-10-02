// Local dev server: serves public/ with the production headers from
// vercel.json and routes /api/scan to the same handler Vercel runs.
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import handler from './api/scan.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const pub = path.join(root, 'public');
const port = Number(process.argv[2] || process.env.PORT || 5191);
const config = JSON.parse(await fs.readFile(path.join(root, 'vercel.json'), 'utf8'));
const globalHeaders = config.headers[0].headers.filter((h) => h.key !== 'Strict-Transport-Security');

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml',
  '.json': 'application/json',
};

http.createServer(async (req, res) => {
  for (const h of globalHeaders) res.setHeader(h.key, h.value);
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/api/scan') return handler(req, res);

  let file = path.normalize(path.join(pub, decodeURIComponent(url.pathname)));
  if (!file.startsWith(pub)) { res.statusCode = 403; return res.end(); }
  try {
    if ((await fs.stat(file)).isDirectory()) file = path.join(file, 'index.html');
    const body = await fs.readFile(file);
    res.setHeader('Content-Type', TYPES[path.extname(file)] || 'application/octet-stream');
    res.end(body);
  } catch {
    res.statusCode = 404;
    res.setHeader('Content-Type', TYPES['.html']);
    res.end(await fs.readFile(path.join(pub, '404.html')));
  }
}).listen(port, () => console.log(`Aegis Scan dev server on http://localhost:${port}`));
