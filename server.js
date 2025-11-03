// server.js — static dev server with compression, CSP, and proper /src module serving
import http from 'node:http';
import { createReadStream, statSync, existsSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { createGzip, createBrotliCompress } from 'node:zlib';
import url from 'node:url';

const __dirname = url.fileURLToPath(new URL('.', import.meta.url));
const host = process.env.HOST || '0.0.0.0';
const port = Number(process.env.PORT || 5173);

const PUBLIC_DIR = resolve(__dirname, 'public');
const SRC_DIR    = resolve(__dirname, 'src');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js':   'application/javascript; charset=utf-8',
  '.mjs':  'application/javascript; charset=utf-8',
  '.css':  'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map':  'application/json; charset=utf-8',
  '.svg':  'image/svg+xml',
  '.png':  'image/png',
  '.jpg':  'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif':  'image/gif',
  '.wasm': 'application/wasm',
  '.ico':  'image/x-icon',
  '.txt':  'text/plain; charset=utf-8',
};

// 🔐 CSP — allow Genesys + OCR (wasm/worker) + data/blob previews
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' https://esm.run https://cdn.jsdelivr.net https://apps.usw2.pure.cloud",
  "script-src-elem 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' https://esm.run https://cdn.jsdelivr.net https://apps.usw2.pure.cloud",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  // allow Genesys API/WS, jsDelivr, esm.run, and Tesseract tessdata host
  "connect-src 'self' data: blob: https://*.usw2.pure.cloud wss://*.usw2.pure.cloud https://esm.run https://cdn.jsdelivr.net https://tessdata.projectnaptha.com",
  // let workers start from blob: and jsDelivr
  "worker-src 'self' blob: https://cdn.jsdelivr.net",
  // older engines still consult child-src
  "child-src 'self' blob: https://*.usw2.pure.cloud",
  "frame-src 'self' https://*.usw2.pure.cloud",
  "frame-ancestors 'self'"
].join('; ');

function cacheHeaders(ext) {
  if (ext === '.html') return 'no-store';
  return 'public, max-age=3600';
}

function send404(res) {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

function compressStream(req, res, rawStream) {
  const ae = req.headers['accept-encoding'] || '';
  if (/\bbr\b/.test(ae)) { res.setHeader('Content-Encoding', 'br'); return rawStream.pipe(createBrotliCompress()); }
  if (/\bgzip\b/.test(ae)) { res.setHeader('Content-Encoding', 'gzip'); return rawStream.pipe(createGzip()); }
  return rawStream;
}

function serveFile(req, res, filePath) {
  if (!existsSync(filePath)) return send404(res);
  const ext = extname(filePath).toLowerCase();
  const ct = MIME[ext] || 'application/octet-stream';

  res.setHeader('Content-Type', ct);
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', cacheHeaders(ext));
  // ⛔ removed COOP/COEP to avoid CORP blocking of third-party scripts
  // res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  // res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');

  const stream = createReadStream(filePath);
  const out = compressStream(req, res, stream);
  out.on('error', () => send404(res));
  out.pipe(res);
}

function route(req, res) {
  try {
    const u = new URL(req.url, `http://${req.headers.host}`);
    let pathname = decodeURIComponent(u.pathname);

    // Support legacy /public/* paths
    if (pathname.startsWith('/public/')) pathname = pathname.replace(/^\/public\//, '/');

    // Root → index
    if (pathname === '/' || pathname === '') {
      return serveFile(req, res, join(PUBLIC_DIR, 'index.html'));
    }

    // Serve ES modules from /src/*
    if (pathname.startsWith('/src/')) {
      const srcPath = join(SRC_DIR, pathname.replace(/^\/src\//, ''));
      if (existsSync(srcPath) && statSync(srcPath).isFile()) {
        return serveFile(req, res, srcPath);
      }
      return send404(res);
    }

    // Serve static from /public
    const publicPath = join(PUBLIC_DIR, pathname.replace(/^\/+/, ''));
    if (existsSync(publicPath) && statSync(publicPath).isFile()) {
      return serveFile(req, res, publicPath);
    }

    // SPA fallback
    return serveFile(req, res, join(PUBLIC_DIR, 'index.html'));
  } catch (e) {
    console.error(e);
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Internal server error');
  }
}

http.createServer(route).listen(port, host, () => {
  console.log(`➡️  Dev server on http://${host}:${port}`);
  console.log('🛡️  COEP/COOP are OFF to allow third-party Genesys scripts.');
  console.log('📦 Serving /public at root and /src as ES modules');
});
