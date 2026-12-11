import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEMO_PRESETS } from './analyzer/presets.mjs';
import { runThreatAnalysis } from './analyzer/riskScorer.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 16384) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) {
      throw new Error('Request payload too large');
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : {};
}

async function serveStatic(res, reqPath) {
  const cleanRel = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, cleanRel);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }

  try {
    const content = await fs.readFile(resolved);
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(content);
  } catch {
    sendJson(res, 404, { error: 'Not found' });
  }
}

export function createAppServer() {
  const recentScans = [];

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;

    if (req.method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, { status: 'ok', service: 'x-radar-consumer' });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/presets') {
      sendJson(res, 200, { presets: DEMO_PRESETS });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/history') {
      sendJson(res, 200, { history: recentScans });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/analyze') {
      try {
        const body = await readJsonBody(req);
        const result = await runThreatAnalysis({
          url: typeof body.url === 'string' ? body.url : '',
          message: typeof body.message === 'string' ? body.message : '',
          liveLookup: body.liveLookup !== false,
        });

        recentScans.unshift({
          analyzedAt: result.analyzedAt,
          target: result.summarySignals.urlAnalyzed || result.summarySignals.registrableDomain || 'Text Message',
          matchedBrand: result.summarySignals.matchedBrand,
          score: result.score,
          level: result.verdict.level,
        });
        if (recentScans.length > 10) recentScans.length = 10;

        sendJson(res, 200, result);
      } catch (err) {
        const status = err instanceof SyntaxError || err.message.includes('Provide') ? 400 : 413;
        sendJson(res, status, { error: err.message });
      }
      return;
    }

    if (req.method === 'GET') {
      await serveStatic(res, pathname);
      return;
    }

    sendJson(res, 405, { error: 'Method not allowed' });
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 3000);
  const server = createAppServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`X-Radar Consumer running at http://127.0.0.1:${port}`);
  });
}
