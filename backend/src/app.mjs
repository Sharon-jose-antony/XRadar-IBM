import { createAnalyzeController } from './controllers/analyzeController.mjs';
import { createHistoryStore } from './services/historyStore.mjs';
import { sendJson, sendPreflight } from './utils/http.mjs';

export { sendJson };

/**
 * Creates a shared /api/* request handler for both the standalone backend server
 * and Vercel serverless functions.
 */
export function createApiHandler() {
  const historyStore = createHistoryStore();
  const controller = createAnalyzeController({ historyStore });

  return async function handleApi(req, res, pathname) {
    if (req.method === 'OPTIONS' && pathname.startsWith('/api/')) {
      sendPreflight(res);
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/health') {
      controller.getHealth(req, res);
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/presets') {
      controller.getPresets(req, res);
      return true;
    }

    if (req.method === 'GET' && pathname === '/api/history') {
      controller.getHistory(req, res);
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/analyze') {
      await controller.postAnalyze(req, res);
      return true;
    }

    if (pathname.startsWith('/api/')) {
      sendJson(res, 404, { error: 'API route not found' });
      return true;
    }

    return false;
  };
}
