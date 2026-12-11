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
  const primaryUrl = trimmedUrl || (extractedUrls[0]?.raw ?? '');

  const urlAnalysis = primaryUrl
    ? analyzeUrlStructure(primaryUrl, trimmedMsg)
    : {
        valid: false,
        findings: [],
        hostname: null,
        registrableDomain: null,
        isShortener: false,
        matchedBrand: null,
        isOfficialBrandDomain: false,
      };

  const nlpAnalysis = analyzeScamLanguage(trimmedMsg);

  let networkAnalysis = {
    performed: false,
    findings: [],
    dns: null,
    tls: null,
    rdap: null,
    redirects: [],
  };

  if (urlAnalysis.valid && liveLookup) {
    networkAnalysis = await inspectLiveNetwork(urlAnalysis.href, { liveLookup: true });
  }

  // Merge findings and deduplicate by ID
  const allFindings = [...urlAnalysis.findings, ...nlpAnalysis.findings, ...networkAnalysis.findings];
  const uniqueMap = new Map();
  for (const f of allFindings) {
    if (!uniqueMap.has(f.id)) uniqueMap.set(f.id, f);
  }
  const findings = [...uniqueMap.values()].sort((a, b) => b.points - a.points);

  let rawScore = findings.reduce((sum, item) => sum + item.points, 0);

  // Official verified domain with zero social-engineering flags gets a clean baseline
  if (urlAnalysis.isOfficialBrandDomain && nlpAnalysis.findings.length === 0 && networkAnalysis.findings.length === 0) {
    rawScore = Math.min(rawScore, 0.5);
  }

  const score = Number(Math.min(10, Math.max(0, rawScore)).toFixed(1));
  const verdict = classifyRisk(score);

  const targetDisplay = urlAnalysis.valid
    ? urlAnalysis.hostname
    : trimmedMsg.slice(0, 60) + (trimmedMsg.length > 60 ? '...' : '');

  const summarySignals = {
    urlAnalyzed: urlAnalysis.valid ? urlAnalysis.href : null,
    registrableDomain: urlAnalysis.registrableDomain,
    matchedBrand: urlAnalysis.matchedBrand,
    isOfficialBrandDomain: urlAnalysis.isOfficialBrandDomain,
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
      matchedBrand: urlAnalysis.matchedBrand,
    }),
  };
}
