import { DEMO_PRESETS } from './analyzer/presets.mjs';
import { runThreatAnalysis } from './analyzer/riskScorer.mjs';

export function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

export async function readJsonBody(req, maxBytes = 16384) {
  if (req.body !== undefined) {
    if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
        throw new Error('Request payload too large');
      }
      return req.body ? JSON.parse(req.body) : {};
    }
    if (Buffer.isBuffer(req.body)) {
      if (req.body.length > maxBytes) {
        throw new Error('Request payload too large');
      }
      const text = req.body.toString('utf8');
      return text ? JSON.parse(text) : {};
    }
    if (req.body && typeof req.body === 'object') {
      return req.body;
    }
  }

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

/**
 * Creates a shared /api/* request handler for both the local Node server
 * and Vercel serverless functions.
 */
export function createApiHandler() {
  const recentScans = [];

  return async function handleApi(req, res, pathname) {
    if (req.method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, { status: 'ok', service: 'x-radar-consumer' });
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/presets') {
      sendJson(res, 200, { presets: DEMO_PRESETS });
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/history') {
      sendJson(res, 200, { history: recentScans });
      return true;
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
      return true;
    }

    return false;
  };
}
