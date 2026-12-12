import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { createFrontendServer } from '../frontend/server.mjs';

function invokeFrontend(server, { method = 'GET', url = '/' }) {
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
        resolve({
          status: this.statusCode,
          headers: this.headers,
          text: Buffer.concat(chunks).toString('utf8'),
        });
      },
    };

    server.emit('request', req, res);
    req.end();
    req.on('error', reject);
  });
}

test('Frontend server serves modular HTML/CSS/JS, runtime-config, and blocks traversal or API/backend files', async () => {
  const server = createFrontendServer({ backendUrl: 'http://127.0.0.1:4000' });

  const home = await invokeFrontend(server, { url: '/' });
  assert.equal(home.status, 200);
  assert.ok(home.text.includes('X-Radar Consumer'));
  assert.ok(home.text.includes('/src/main.js'));
  assert.ok(home.text.includes('/styles/main.css'));

  const runtimeConfig = await invokeFrontend(server, { url: '/runtime-config.js' });
  assert.equal(runtimeConfig.status, 200);
  assert.ok(runtimeConfig.text.includes('http://127.0.0.1:4000'));

  const mainJs = await invokeFrontend(server, { url: '/src/main.js' });
  assert.equal(mainJs.status, 200);
  assert.ok(mainJs.text.includes('analyzeThreat'));

  const cssRes = await invokeFrontend(server, { url: '/styles/main.css' });
  assert.equal(cssRes.status, 200);

  const traversalRes = await invokeFrontend(server, { url: '/..%2Fserver.mjs' });
  assert.equal(traversalRes.status, 403);

  const normalizedRes = await invokeFrontend(server, { url: '/../server.mjs' });
  assert.equal(normalizedRes.status, 404);

  const postRes = await invokeFrontend(server, { method: 'POST', url: '/api/analyze' });
  assert.equal(postRes.status, 405);
});
