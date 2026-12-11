/**
 * Everyday Social Engineering & Scam TTP Classifier
 * Maps SMS, WhatsApp, and email lures to MITRE ATT&CK / IBM X-Force style indicators.
 */

const SCAM_RULES = [
  {
    id: 'SE_ARTIFICIAL_URGENCY',
    category: 'Social Engineering',
    mitreRef: 'T1566 (Phishing — Urgency Pressure)',
    severity: 'high',
    points: 2.0,
    title: 'Artificial Urgency / Fear Pressure',
    detail: 'Uses threats of immediate suspension, disconnection, or legal penalty to stop you from verifying.',
    patterns: [
      /\b(urgent|immediately|within\s+\d+\s*(min|minute|minutes|hr|hrs|hour|hours)|today\s+only|last\s+chance|final\s+warning)\b/i,
      /\b(account\s+(will\s+be\s+)?(blocked|suspended|frozen|deactivated|closed)|disconnected\s+tonight|legal\s+action)\b/i,
    ],
  },
  {
    id: 'SE_CREDENTIAL_KYC_HARVEST',
    category: 'Credential Harvesting',
    mitreRef: 'T1598 (Phishing for Information)',
    severity: 'critical',
    points: 2.5,
    title: 'KYC / OTP / Sensitive Credential Request',
    detail: 'Prompts for KYC updates, OTP codes, PINs, or ID documents via an external link or message.',
    patterns: [
      /\b(update|complete|submit|verify)\s+(your\s+)?(kyc|pan|aadhaar|ssn|account|card)\b/i,
      /\b(re-?kyc|kyc\s+(expired|pending|suspended|blocked)|pending\s+kyc)\b/i,
      /\b(share|enter|send)\s+(the\s+|your\s+)?(otp|pin|cvv|password)\b/i,
      /\bconfirm\s+bank\s+details\b/i,
    ],
  },
  {
    id: 'SE_ADVANCE_FEE_BAIT',
    category: 'Financial Lure',
    mitreRef: 'X-Force Financial Fraud TTP',
    severity: 'high',
    points: 2.2,
    title: 'Small-Fee / Prize / Refund Bait',
    detail: 'Asks for a tiny "verification/customs fee" or promises an unexpected lottery, cashback, or refund.',
    patterns: [
      /\b(customs\s+fee|redelivery\s+fee|processing\s+fee|refundable\s+deposit|pay\s+(rs\.?|₹|\$)\s*\d+)\b/i,
      /\b(you\s+(have\s+)?won|claim\s+(your\s+)?(prize|reward|cashback|refund)|lottery\s+winner)\b/i,
    ],
  },
  {
    id: 'SE_FAKE_SUPPORT_CHANNEL',
    category: 'Fake Customer Care',
    mitreRef: 'T1583 (Acquire Infrastructure — Impersonation)',
    severity: 'high',
    points: 2.0,
    title: 'Suspicious Off-Channel Helpline / Remote-Support Lure',
    detail: 'Directs you to call an unverified mobile number or install remote-support apps (e.g., AnyDesk/TeamViewer/QuickSupport).',
    patterns: [
      /\b(call\s+(our\s+)?(helpline|executive|officer|customer\s+care)\s*(at|on)?|whatsapp\s+(support|now))\b/i,
      /\b(anydesk|teamviewer|quicksupport|rustdesk)\b/i,
    ],
  },
  {
    id: 'SE_DELIVERY_BILL_LURE',
    category: 'Everyday Pretext',
    mitreRef: 'Smishing Pretext Pattern',
    severity: 'medium',
    points: 1.5,
    title: 'Parcel / Utility Bill Pretext',
    detail: 'Uses common daily triggers (missed delivery, unpaid power/gas bill) to get a quick click.',
    patterns: [
      /\b(package\s+(is\s+)?on\s+hold|delivery\s+failed|incomplete\s+address|parcel\s+returned)\b/i,
      /\b(electricity\s+(bill|power)\s+(overdue|unpaid|cut|will\s+be\s+disconnected)|bill\s+not\s+updated)\b/i,
    ],
  },
];

export function extractPhoneNumbers(text) {
  if (!text) return [];
  const matches = text.match(/(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3,5}\)?[-.\s]?)?\d{3,6}[-.\s]?\d{4,5}\b/g) || [];
  return [...new Set(matches.map((m) => m.trim()).filter((m) => m.replace(/\D/g, '').length >= 8))];
}

export function analyzeScamLanguage(text) {
  if (!text || !text.trim()) {
    return { findings: [], phoneNumbers: [], matchedTactics: [] };
  }

  const findings = [];
  const matchedTactics = [];

  for (const rule of SCAM_RULES) {
    const isHit = rule.patterns.some((regex) => regex.test(text));
    if (isHit) {
      matchedTactics.push(rule.mitreRef);
      findings.push({
        id: rule.id,
        category: rule.category,
        mitreRef: rule.mitreRef,
        severity: rule.severity,
        points: rule.points,
        title: rule.title,
        detail: rule.detail,
      });
    }
  }

  const phoneNumbers = extractPhoneNumbers(text);
  if (phoneNumbers.length > 0 && findings.length > 0) {
    findings.push({
      id: 'SE_PHONE_IN_SCAM_MSG',
      category: 'Fake Customer Care',
      severity: 'medium',
      points: 0.8,
      title: `Unverified Callback Number Detected (${phoneNumbers[0]})`,
      detail: 'Never call phone numbers sent inside SMS/WhatsApp alerts—always dial the number on the back of your card or official app.',
    });
  }

  return {
    findings,
    phoneNumbers,
    matchedTactics,
  };
}
