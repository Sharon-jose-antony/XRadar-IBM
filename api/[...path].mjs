import { createApiHandler, sendJson } from '../backend/src/app.mjs';

const handleApi = createApiHandler();

/**
 * Vercel catch-all serverless entry point for /api/* routes.
 */
export default async function handler(req, res) {
  const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  let pathname = reqUrl.pathname;
  if (req.query?.path) {
    const segments = Array.isArray(req.query.path) ? req.query.path : [req.query.path];
    pathname = `/api/${segments.join('/')}`;
  }

  const handled = await handleApi(req, res, pathname);
  if (!handled) {
    sendJson(res, 404, { error: 'API route not found' });
  }
}
