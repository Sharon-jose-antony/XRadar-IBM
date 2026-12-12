import { SERVER_CONFIG } from '../config/constants.mjs';

export class PayloadTooLargeError extends Error {
  constructor(message = 'Request payload too large') {
    super(message);
    this.name = 'PayloadTooLargeError';
  }
}

export function getCorsHeaders(origin = SERVER_CONFIG.corsOrigin) {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
  };
}

export function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...getCorsHeaders(),
    ...extraHeaders,
  });
  res.end(body);
}

export function sendPreflight(res) {
  res.writeHead(204, {
    ...getCorsHeaders(),
    'Content-Length': '0',
  });
  res.end();
}

export async function readJsonBody(req, maxBytes = SERVER_CONFIG.maxBodyBytes) {
  if (req.body !== undefined) {
    if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
        throw new PayloadTooLargeError();
      }
      return req.body ? JSON.parse(req.body) : {};
    }
    if (Buffer.isBuffer(req.body)) {
      if (req.body.length > maxBytes) {
        throw new PayloadTooLargeError();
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
      throw new PayloadTooLargeError();
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : {};
}
