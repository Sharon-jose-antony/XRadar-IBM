import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import vercelHandler from '../api/[...path].mjs';
import { createBackendServer } from '../backend/src/server.mjs';

function invokeServer(server, { method = 'GET', url = '/', body = null }) {
  return new Promise((resolve, reject) => {
    const req = new PassThrough();
    req.method = method;
    req.url = url;
    req.headers = { host: '127.0.0.1:4000' };

    const chunks = [];
    const res = {
      statusCode: 200,
      headers: {},
      writeHead(status, headers = {}) {
        this.statusCode = status;
        this.headers = headers;
      },
      end(data) {
        if (data) chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(String(data)));
        const raw = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(raw);
        } catch {
          // Non-JSON response
        }
        resolve({ status: this.statusCode, headers: this.headers, text: raw, json });
      },
    };

    server.emit('request', req, res);
    if (body !== null) {
      req.end(typeof body === 'string' ? body : JSON.stringify(body));
    } else {
      req.end();
    }
    req.on('error', reject);
  });
}

test('Backend API server handles CORS, presets, threat analysis, history, and rejects non-API routes', async () => {
  const server = createBackendServer();

  const preflight = await invokeServer(server, { method: 'OPTIONS', url: '/api/analyze' });
  assert.equal(preflight.status, 204);
  assert.ok(preflight.headers['Access-Control-Allow-Origin']);

  const health = await invokeServer(server, { url: '/api/health' });
  assert.equal(health.status, 200);
  assert.equal(health.json.status, 'ok');
  assert.ok(health.headers['Access-Control-Allow-Origin']);

  const presetsRes = await invokeServer(server, { url: '/api/presets' });
  assert.equal(presetsRes.status, 200);
  assert.ok(Array.isArray(presetsRes.json.presets) && presetsRes.json.presets.length >= 5);

  const analyzeRes = await invokeServer(server, {
    method: 'POST',
    url: '/api/analyze',
    body: {
      url: 'http://hdfc-kyc-help.xyz/login',
      message: 'Urgent: update KYC now',
      liveLookup: false,
    },
  });
  assert.equal(analyzeRes.status, 200);
  assert.equal(analyzeRes.json.verdict.level, 'CRITICAL');
  assert.ok(analyzeRes.json.familyAlertCard.includes('[X-Radar Consumer Alert]'));

  const historyRes = await invokeServer(server, { url: '/api/history' });
  assert.equal(historyRes.status, 200);
  assert.equal(historyRes.json.history.length, 1);

  const badRes = await invokeServer(server, {
    method: 'POST',
    url: '/api/analyze',
    body: { url: '', message: '' },
  });
  assert.equal(badRes.status, 400);

  const rootRes = await invokeServer(server, { url: '/' });
  assert.equal(rootRes.status, 404);
});

test('Vercel serverless handler supports pre-parsed req.body and query path fallback', async () => {
  const invokeVercel = ({ method = 'GET', url = '/api/health', query = {}, body = undefined }) =>
    new Promise((resolve) => {
      const req = new PassThrough();
      req.method = method;
      req.url = url;
      req.headers = { host: 'xradar.vercel.app' };
      req.query = query;
      if (body !== undefined) req.body = body;

      const chunks = [];
      const res = {
        statusCode: 200,
        headers: {},
        writeHead(status, headers = {}) {
          this.statusCode = status;
          this.headers = headers;
        },
        end(data) {
          if (data) chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(String(data)));
          resolve({ status: this.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
        },
      };
      vercelHandler(req, res);
    });

  const health = await invokeVercel({ url: '/api/health' });
  assert.equal(health.status, 200);
  assert.equal(health.json.status, 'ok');

  const analyze = await invokeVercel({
    method: 'POST',
    url: '/api/[...path]',
    query: { path: ['analyze'] },
    body: {
      url: 'http://sbi-kyc-help.xyz/login',
      message: 'Urgent: update KYC now',
      liveLookup: false,
    },
  });
  assert.equal(analyze.status, 200);
  assert.equal(analyze.json.verdict.level, 'CRITICAL');
});
