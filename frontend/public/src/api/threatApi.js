import { getApiBaseUrl } from '../config.js';

function apiUrl(path) {
  return `${getApiBaseUrl()}${path}`;
}

export async function fetchPresets() {
  const res = await fetch(apiUrl('/api/presets'));
  if (!res.ok) {
    throw new Error('Failed to load presets.');
  }
  const data = await res.json();
  return data.presets || [];
}

export async function fetchHistory() {
  const res = await fetch(apiUrl('/api/history'));
  if (!res.ok) {
    throw new Error('Failed to load scan history.');
  }
  const data = await res.json();
  return data.history || [];
}

export async function analyzeThreat({ url, message, liveLookup }) {
  const res = await fetch(apiUrl('/api/analyze'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, message, liveLookup }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Analysis failed.');
  }
  return data;
}
