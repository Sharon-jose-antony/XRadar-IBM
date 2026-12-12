import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApiHandler, sendJson } from './app.mjs';
import { SERVER_CONFIG } from './config/constants.mjs';

const __filename = fileURLToPath(import.meta.url);

/**
 * Creates the standalone Backend REST API HTTP server (no static frontend assets).
 */
export function createBackendServer() {
  const handleApi = createApiHandler();

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;

    if (await handleApi(req, res, pathname)) {
      return;
    }

    sendJson(res, 404, { error: 'Not found. Use /api/* endpoints.' });
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const server = createBackendServer();
  server.listen(SERVER_CONFIG.port, SERVER_CONFIG.host, () => {
    console.log(`X-Radar Backend API listening at http://${SERVER_CONFIG.host}:${SERVER_CONFIG.port}`);
  });
}
