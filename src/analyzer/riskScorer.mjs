import { analyzeUrlStructure, extractUrlsFromText } from './brandDetector.mjs';
import { inspectLiveNetwork } from './networkInspector.mjs';
import { analyzeScamLanguage } from './scamNlp.mjs';

function classifyRisk(score) {
  if (score >= 7.5) {
    return {
      level: 'CRITICAL',
      label: 'Likely Scam / Phishing',
      color: 'critical',
      action: 'Do NOT click the link, call the number, or share any OTP/money. Block and report the sender immediately.',
    };
  }
  if (score >= 5.0) {
    return {
      level: 'HIGH',
      label: 'High Risk — Treat as Suspicious',
      color: 'high',
      action: 'Avoid entering passwords or payment details. Open the official app or type the trusted website manually.',
    };
  }
  if (score >= 2.5) {
    return {
      level: 'MEDIUM',
      label: 'Caution — Verify Independently',
      color: 'medium',
      action: 'Some warning signs detected. Confirm independently via the official brand app before taking action.',
    };
  }
  return {
    level: 'LOW',
    label: 'Low Risk / Looks Legitimate',
    color: 'safe',
    action: 'No major spoofing or scam indicators found, though you should always verify before sharing sensitive data.',
  };
}

function buildFamilyAlertCard({ score, verdict, targetDisplay, findings, matchedBrand }) {
  const topReasons = findings.slice(0, 3).map((f) => `- ${f.title}`).join('\n');
  const brandLine = matchedBrand ? `Targeted Brand: ${matchedBrand}\n` : '';
  return [
    `[X-Radar Consumer Alert] ${verdict.label} (Score: ${score.toFixed(1)}/10)`,
    `Checked: ${targetDisplay}`,
    brandLine + (topReasons ? `Red Flags:\n${topReasons}` : 'No red flags detected.'),
    `Advice: ${verdict.action}`,
  ]
    .filter(Boolean)
    .join('\n');
}

export async function runThreatAnalysis({ url = '', message = '', liveLookup = true } = {}) {
  const trimmedUrl = (url || '').trim();
  const trimmedMsg = (message || '').trim();

  if (!trimmedUrl && !trimmedMsg) {
    throw new Error('Provide a suspicious URL, SMS/WhatsApp message, or both.');
  }

  const extractedUrls = extractUrlsFromText(trimmedMsg);
  const candidateRaws = [];
  if (trimmedUrl) candidateRaws.push(trimmedUrl);
  for (const item of extractedUrls) {
    if (candidateRaws.length >= 5) break;
    if (!candidateRaws.some((existing) => existing.toLowerCase() === item.raw.toLowerCase())) {
      candidateRaws.push(item.raw);
    }
  }

  const urlAnalyses = candidateRaws
    .map((raw) => analyzeUrlStructure(raw, trimmedMsg))
    .filter((res) => res.valid);

  // Pick the highest-risk URL as primary if user didn't supply one, or keep explicit URL unless message hides a worse one
  let urlAnalysis = urlAnalyses[0] || {
    valid: false,
    findings: [],
    hostname: null,
    registrableDomain: null,
    isShortener: false,
    isAbusedHosting: false,
    matchedBrand: null,
    isOfficialBrandDomain: false,
  };

  if (!trimmedUrl && urlAnalyses.length > 1) {
    urlAnalysis = [...urlAnalyses].sort((a, b) => {
      const sumA = a.findings.reduce((s, f) => s + f.points, 0);
      const sumB = b.findings.reduce((s, f) => s + f.points, 0);
      return sumB - sumA;
    })[0];
  }

  const nlpAnalysis = analyzeScamLanguage(trimmedMsg);

  let networkAnalysis = {
    performed: false,
    findings: [],
    dns: null,
    tls: null,
    rdap: null,
    redirects: [],
    finalUrl: null,
  };

  if (urlAnalysis.valid && liveLookup) {
    networkAnalysis = await inspectLiveNetwork(urlAnalysis.href, { liveLookup: true });
  }

  // Re-analyze resolved redirect destination if it landed on a different host (e.g. bit.ly -> evil.xyz)
  let redirectTargetAnalysis = null;
  if (networkAnalysis.finalUrl && urlAnalysis.valid) {
    const destCheck = analyzeUrlStructure(networkAnalysis.finalUrl, trimmedMsg);
    if (destCheck.valid && destCheck.hostname !== urlAnalysis.hostname) {
      redirectTargetAnalysis = destCheck;
    }
  }

  const secondaryUrlFindings = urlAnalyses.flatMap((ua) => ua.findings);
  const redirectFindings = (redirectTargetAnalysis?.findings || []).map((f) => ({
    ...f,
    id: `REDIRECT_${f.id}`,
    title: `[Redirect Target] ${f.title}`,
  }));

  // Merge findings and deduplicate by ID
  const allFindings = [
    ...secondaryUrlFindings,
    ...redirectFindings,
    ...nlpAnalysis.findings,
    ...networkAnalysis.findings,
  ];
  const uniqueMap = new Map();
  for (const f of allFindings) {
    if (!uniqueMap.has(f.id)) uniqueMap.set(f.id, f);
  }
  const findings = [...uniqueMap.values()].sort((a, b) => b.points - a.points);

  let rawScore = findings.reduce((sum, item) => sum + item.points, 0);

  const allUrlsOfficial = urlAnalyses.length > 0 && urlAnalyses.every((u) => u.isOfficialBrandDomain);
  const noBrandMismatch = !findings.some((f) => f.id === 'BRAND_DOMAIN_MISMATCH');

  // Official verified domain with zero social-engineering, brand-mismatch, or network flags gets a clean baseline
  if (allUrlsOfficial && noBrandMismatch && nlpAnalysis.findings.length === 0 && networkAnalysis.findings.length === 0) {
    rawScore = Math.min(rawScore, 0.5);
  }

  // Shortener that cleanly redirects to an official brand domain with no NLP/network flags stays LOW
  if (
    urlAnalysis.isShortener &&
    redirectTargetAnalysis?.isOfficialBrandDomain &&
    redirectFindings.length === 0 &&
    nlpAnalysis.findings.length === 0 &&
    networkAnalysis.findings.length === 0
  ) {
    rawScore = Math.min(rawScore, 1.5);
  }

  const score = Number(Math.min(10, Math.max(0, rawScore)).toFixed(1));
  const verdict = classifyRisk(score);

  const effectiveBrand =
    urlAnalyses.find((u) => !u.isOfficialBrandDomain && u.matchedBrand)?.matchedBrand ||
    redirectTargetAnalysis?.matchedBrand ||
    urlAnalysis.matchedBrand;

  const targetDisplay = urlAnalysis.valid
    ? urlAnalysis.hostname
    : trimmedMsg.slice(0, 60) + (trimmedMsg.length > 60 ? '...' : '');

  const summarySignals = {
    urlAnalyzed: urlAnalysis.valid ? urlAnalysis.href : null,
    registrableDomain: urlAnalysis.registrableDomain,
    finalDestination: redirectTargetAnalysis?.href || networkAnalysis.finalUrl || null,
    matchedBrand: effectiveBrand,
    isOfficialBrandDomain: allUrlsOfficial && noBrandMismatch,
    extractedUrls: extractedUrls.map((u) => u.raw),
    phoneNumbers: nlpAnalysis.phoneNumbers,
    mitreTactics: nlpAnalysis.matchedTactics,
  };

  return {
    analyzedAt: new Date().toISOString(),
    score,
    verdict,
    summarySignals,
    findings,
    network: {
      performed: networkAnalysis.performed,
      blockedReason: networkAnalysis.blockedReason || null,
      dns: networkAnalysis.dns,
      tls: networkAnalysis.tls,
      rdap: networkAnalysis.rdap,
      redirects: networkAnalysis.redirects,
    },
    familyAlertCard: buildFamilyAlertCard({
      score,
      verdict,
      targetDisplay,
      findings,
      matchedBrand: effectiveBrand,
    }),
  };
}
