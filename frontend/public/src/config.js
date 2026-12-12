/**
 * Resolves the backend API base URL from runtime-config.js (empty string = same-origin).
 */
export function getApiBaseUrl() {
  const raw = typeof window !== 'undefined' && typeof window.__XRADAR_API_BASE__ === 'string'
    ? window.__XRADAR_API_BASE__
    : '';
  return raw.replace(/\/+$/, '');
}
