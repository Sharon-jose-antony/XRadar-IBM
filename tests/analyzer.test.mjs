import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { analyzeUrlStructure, extractUrlsFromText } from '../src/analyzer/brandDetector.mjs';
import { inspectLiveNetwork, isPrivateOrLocalIp } from '../src/analyzer/networkInspector.mjs';
import { DEMO_PRESETS } from '../src/analyzer/presets.mjs';
import { runThreatAnalysis } from '../src/analyzer/riskScorer.mjs';
import { createAppServer } from '../src/server.mjs';
import vercelHandler from '../api/[...path].mjs';

function invokeServer(server, { method = 'GET', url = '/', body = null }) {
  return new Promise((resolve, reject) => {
    const req = new PassThrough();
    req.method = method;
    req.url = url;
    req.headers = { host: '127.0.0.1:3000' };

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

test('detects bank impersonation and KYC smishing as CRITICAL', async () => {
  const preset = DEMO_PRESETS.find((p) => p.id === 'bank-kyc-smishing');
  const result = await runThreatAnalysis({
    url: preset.url,
    message: preset.message,
    liveLookup: false,
  });

  assert.equal(result.verdict.level, 'CRITICAL');
  assert.ok(result.score >= 7.5);
  assert.equal(result.summarySignals.matchedBrand, 'State Bank of India (SBI)');
  assert.ok(result.findings.some((f) => f.id === 'BRAND_IMPERSONATION_DOMAIN'));
  assert.ok(result.findings.some((f) => f.id === 'SE_CREDENTIAL_KYC_HARVEST'));
});

test('detects subdomain deception targeting India Post', () => {
  const res = analyzeUrlStructure('https://indiapost.gov.in.parcel-track-pay.top/reschedule');
  assert.equal(res.registrableDomain, 'parcel-track-pay.top');
  assert.equal(res.isOfficialBrandDomain, false);
  assert.ok(res.findings.some((f) => f.id === 'DEEP_SUBDOMAIN'));
  assert.ok(res.findings.some((f) => f.id === 'BRAND_IMPERSONATION_DOMAIN'));
});

test('detects hyphenated typosquatting domain targeting PayPal', () => {
  const res = analyzeUrlStructure('https://paypa1-security-check.click/login');
  assert.equal(res.matchedBrand, 'PayPal');
  assert.ok(res.findings.some((f) => f.id === 'TYPOSQUATTING_DOMAIN'));
});

test('does not false-positive on short brand substring inside unrelated words', () => {
  const res = analyzeUrlStructure('https://climb.example.com/outdoor');
  assert.equal(res.matchedBrand, null);
  assert.equal(res.findings.length, 0);
});

test('marks official IBM SkillsBuild link as LOW risk', async () => {
  const result = await runThreatAnalysis({
    url: 'https://skillsbuild.org/',
    message: 'Explore free cybersecurity courses on IBM SkillsBuild.',
    liveLookup: false,
  });

  assert.equal(result.verdict.level, 'LOW');
  assert.equal(result.summarySignals.isOfficialBrandDomain, true);
  assert.ok(result.score <= 2.4);
});

test('detects message-only electricity disconnection scam without URL', async () => {
  const preset = DEMO_PRESETS.find((p) => p.id === 'fake-electricity-cut');
  const result = await runThreatAnalysis({
    url: '',
    message: preset.message,
    liveLookup: false,
  });

  assert.ok(result.score >= 5.0);
  assert.ok(result.summarySignals.phoneNumbers.includes('9123456780'));
  assert.ok(result.findings.some((f) => f.id === 'SE_FAKE_SUPPORT_CHANNEL'));
});

test('extracts URLs cleanly from raw SMS text', () => {
  const urls = extractUrlsFromText('Check https://hdfcbank.com/login or bit.ly/3xFake!');
  assert.equal(urls.length, 2);
});

test('SSRF guard blocks loopback and private IPs', async () => {
  assert.equal(isPrivateOrLocalIp('127.0.0.1'), true);
  assert.equal(isPrivateOrLocalIp('192.168.1.10'), true);
  assert.equal(isPrivateOrLocalIp('8.8.8.8'), false);

  const blocked = await inspectLiveNetwork('http://127.0.0.1:8080/admin', { liveLookup: true });
  assert.equal(blocked.performed, false);
  assert.ok(blocked.blockedReason);
});

test('HTTP server serves UI, presets, analyzes threats, updates history, and blocks traversal', async () => {
  const server = createAppServer();

  const home = await invokeServer(server, { url: '/' });
  assert.equal(home.status, 200);
  assert.ok(home.text.includes('X-Radar Consumer'));

  const health = await invokeServer(server, { url: '/api/health' });
  assert.equal(health.status, 200);
  assert.equal(health.json.status, 'ok');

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

  const traversalRes = await invokeServer(server, { url: '/../package.json' });
  assert.notEqual(traversalRes.status, 200);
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
