import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { getRegistrableDomain, parseUrlSafely } from './brandDetector.mjs';

const NETWORK_TIMEOUT_MS = 5000;

export function isPrivateOrLocalIp(ip) {
  if (!ip || !net.isIP(ip)) return false;
  if (ip === '::1' || ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd')) {
    return true;
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4) return false;
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function resolveSafeAddress(hostname) {
  if (hostname === 'localhost' || hostname.endsWith('.local')) {
    return { blocked: true, reason: 'Localhost / internal hostname blocked for safety.' };
  }
  if (net.isIP(hostname)) {
    if (isPrivateOrLocalIp(hostname)) {
      return { blocked: true, reason: 'Private or loopback IP blocked for safety.' };
    }
    return { blocked: false, addresses: [hostname] };
  }
  try {
    const records = await withTimeout(dns.lookup(hostname, { all: true }), NETWORK_TIMEOUT_MS, 'DNS lookup');
    const ips = records.map((r) => r.address);
    if (ips.some(isPrivateOrLocalIp)) {
      return { blocked: true, reason: 'Resolved to private/internal IP.' };
    }
    return { blocked: false, addresses: ips };
  } catch (err) {
    return { blocked: false, addresses: [], dnsError: err.message };
  }
}

async function inspectTlsCertificate(hostname) {
  return withTimeout(
    new Promise((resolve) => {
      const socket = tls.connect(
        { host: hostname, port: 443, servername: hostname, rejectUnauthorized: false },
        () => {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !cert.valid_from) {
            resolve({ available: false, reason: 'No certificate presented' });
            return;
          }
          const validFrom = new Date(cert.valid_from);
          const validTo = new Date(cert.valid_to);
          const now = new Date();
          const certAgeDays = Math.floor((now - validFrom) / (1000 * 60 * 60 * 24));
          resolve({
            available: true,
            authorized,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown Issuer',
            subjectCN: cert.subject?.CN || hostname,
            validFrom: validFrom.toISOString(),
            validTo: validTo.toISOString(),
            expired: now > validTo,
            certAgeDays,
          });
        }
      );
      socket.on('error', (err) => {
        resolve({ available: false, reason: err.message });
      });
    }),
    NETWORK_TIMEOUT_MS,
    'TLS inspection'
  ).catch((err) => ({ available: false, reason: err.message }));
}

async function lookupRdapDomainAge(registrableDomain) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), NETWORK_TIMEOUT_MS);
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    clearTimeout(timer);
    if (!res.ok) {
      return { available: false, reason: `RDAP returned HTTP ${res.status}` };
    }
    const data = await res.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const regEvent = events.find((e) => e.eventAction === 'registration');
    if (!regEvent?.eventDate) {
      return { available: false, reason: 'Registration date not listed in RDAP' };
    }
    const createdAt = new Date(regEvent.eventDate);
    const ageDays = Math.max(0, Math.floor((Date.now() - createdAt.getTime()) / (1000 * 60 * 60 * 24)));
    return {
      available: true,
      createdAt: createdAt.toISOString().slice(0, 10),
      ageDays,
    };
  } catch (err) {
    return { available: false, reason: err.name === 'AbortError' ? 'RDAP lookup timed out' : err.message };
  }
}

async function traceRedirectChain(startUrl, maxHops = 5) {
  const hops = [];
  let currentUrl = startUrl;

  for (let i = 0; i < maxHops; i++) {
    const parsed = parseUrlSafely(currentUrl);
    if (!parsed) break;
    const dnsGuard = await resolveSafeAddress(parsed.hostname);
    if (dnsGuard.blocked) {
      hops.push({ url: currentUrl, status: 'BLOCKED', note: dnsGuard.reason });
      break;
    }

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), NETWORK_TIMEOUT_MS);
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; X-Radar-Consumer/1.0)' },
      });
      clearTimeout(timer);
      await res.body?.cancel().catch(() => {});

      hops.push({ url: currentUrl, status: res.status });
      const location = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && location) {
        currentUrl = new URL(location, currentUrl).href;
      } else {
        break;
      }
    } catch (err) {
      hops.push({ url: currentUrl, status: 'UNREACHABLE', note: err.message });
      break;
    }
  }

  return hops;
}

export async function inspectLiveNetwork(rawUrl, options = { liveLookup: true }) {
  const parsed = parseUrlSafely(rawUrl);
  if (!parsed || !options.liveLookup) {
    return { performed: false, findings: [], dns: null, tls: null, rdap: null, redirects: [], finalUrl: null };
  }

  const hostname = parsed.hostname.toLowerCase();
  const registrableDomain = getRegistrableDomain(hostname);
  const dnsCheck = await resolveSafeAddress(hostname);

  if (dnsCheck.blocked) {
    return {
      performed: false,
      blockedReason: dnsCheck.reason,
      findings: [],
      dns: dnsCheck,
      tls: null,
      rdap: null,
      redirects: [],
      finalUrl: null,
    };
  }

  const hasResolvableIp = Array.isArray(dnsCheck.addresses) && dnsCheck.addresses.length > 0;

  const [tlsInfo, rdapInfo, redirects] = await Promise.all([
    hasResolvableIp ? inspectTlsCertificate(hostname) : Promise.resolve({ available: false, reason: 'DNS did not resolve' }),
    net.isIP(hostname) ? Promise.resolve({ available: false, reason: 'N/A (Raw IP)' }) : lookupRdapDomainAge(registrableDomain),
    hasResolvableIp ? traceRedirectChain(parsed.href) : Promise.resolve([]),
  ]);

  const findings = [];

  if (!hasResolvableIp && dnsCheck.dnsError) {
    findings.push({
      id: 'DNS_UNRESOLVED',
      category: 'Infrastructure',
      severity: 'medium',
      points: 1.0,
      title: 'Domain Failed DNS Resolution',
      detail: `Domain "${hostname}" could not be resolved (${dnsCheck.dnsError}). It may be invalid, unconfigured, or already taken down.`,
    });
  }

  if (rdapInfo?.available && rdapInfo.ageDays < 30) {
    findings.push({
      id: 'NEWLY_REGISTERED_DOMAIN',
      category: 'Infrastructure',
      severity: 'critical',
      points: 3.2,
      title: `Brand-New Domain (${rdapInfo.ageDays} Days Old)`,
      detail: `Registered on ${rdapInfo.createdAt}. Phishing campaigns frequently spin up fresh domains under 30 days old.`,
    });
  } else if (rdapInfo?.available && rdapInfo.ageDays < 180) {
    findings.push({
      id: 'YOUNG_DOMAIN',
      category: 'Infrastructure',
      severity: 'medium',
      points: 1.2,
      title: `Relatively Young Domain (${rdapInfo.ageDays} Days Old)`,
      detail: `Created on ${rdapInfo.createdAt}. Verify carefully before entering credentials or payments.`,
    });
  }

  if (tlsInfo?.available && tlsInfo.expired) {
    findings.push({
      id: 'TLS_EXPIRED',
      category: 'Transport Security',
      severity: 'high',
      points: 2.0,
      title: 'Expired SSL/TLS Certificate',
      detail: `Certificate expired on ${tlsInfo.validTo.slice(0, 10)}.`,
    });
  } else if (tlsInfo?.available && !tlsInfo.authorized) {
    findings.push({
      id: 'TLS_UNTRUSTED',
      category: 'Transport Security',
      severity: 'high',
      points: 2.0,
      title: 'Untrusted / Self-Signed SSL Certificate',
      detail: 'Certificate is not trusted by standard root certificate authorities.',
    });
  }

  const validRedirects = redirects.filter((h) => typeof h.status === 'number' && h.status >= 300 && h.status < 400);
  if (validRedirects.length >= 2) {
    findings.push({
      id: 'MULTI_HOP_REDIRECT',
      category: 'URL Obfuscation',
      severity: 'medium',
      points: 1.3,
      title: `Multi-Hop Redirect Chain (${redirects.length} Hops)`,
      detail: 'Link bounces across multiple destinations before landing, often used to evade filters.',
    });
  }

  const lastHop = redirects[redirects.length - 1];
  const finalUrl = lastHop && lastHop.status !== 'BLOCKED' && lastHop.status !== 'UNREACHABLE' ? lastHop.url : null;

  return {
    performed: true,
    findings,
    dns: dnsCheck,
    tls: tlsInfo,
    rdap: rdapInfo,
    redirects,
    finalUrl,
  };
}
