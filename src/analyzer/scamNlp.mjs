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
      /\b(urgent|immediately|action\s+required|today\s+only|last\s+chance|final\s+warning|act\s+now)\b/i,
      /\b(within\s+\d+\s*(min|minute|minutes|hr|hrs|hour|hours|day|days)|expires?\s+(today|soon|in\s+\d+))\b/i,
      /\b((account|card|wallet|sim|id)\s+(will\s+be\s+|has\s+been\s+|is\s+)?(blocked|suspended|frozen|deactivated|closed|locked|restricted|limited|compromised))\b/i,
      /\b(unusual\s+(sign-?in|login|activity)|unauthorized\s+(transaction|access|attempt)|disconnected\s+tonight|legal\s+action|avoid\s+(suspension|deactivation|closure))\b/i,
    ],
  },
  {
    id: 'SE_CREDENTIAL_KYC_HARVEST',
    category: 'Credential Harvesting',
    mitreRef: 'T1598 (Phishing for Information)',
    severity: 'critical',
    points: 2.5,
    title: 'KYC / OTP / Sensitive Credential Request',
    detail: 'Prompts for KYC updates, OTP codes, PINs, passwords, or personal identity details via an external link or message.',
    patterns: [
      /\b(update|complete|submit|verify|confirm|re-?activate|reset)\s+(your\s+)?(kyc|pan|aadhaar|ssn|account|card|identity|details|profile|login|password|billing|payment|wallet|bank|email)\b/i,
      /\b(re-?kyc|kyc\s+(expired|pending|suspended|blocked|update)|pending\s+kyc|security\s+check)\b/i,
      /\b(share|enter|send|provide|confirm)\s+(the\s+|your\s+)?(otp|pin|cvv|password|passcode|bank\s+details|card\s+details|seed\s+phrase)\b/i,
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
    detail: 'Asks for a tiny "verification/customs fee" or promises an unexpected lottery, cashback, gift, or tax refund.',
    patterns: [
      /\b(customs\s+(fee|duty|clearance)|redelivery\s+fee|processing\s+fee|refundable\s+deposit|pay\s+(only\s+|just\s+)?(rs\.?|inr|₹|\$|usd|eur)\s*\d+)\b/i,
      /\b(you\s+(have\s+|'ve\s+)?(won|been\s+selected)|congratulations|lottery\s+winner|tax\s+refund|unclaimed\s+(funds|refund|amount))\b/i,
      /\b(claim\s+(your\s+)?(prize|reward|cashback|refund|gift|bonus|voucher)|free\s+(gift|iphone|voucher|reward))\b/i,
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
      /\b(call\s+(our\s+)?(helpline|executive|officer|customer\s+(care|support|service))\s*(at|on)?|whatsapp\s+(support|now)|dm\s+(us|me)\s+on)\b/i,
      /\b(anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|screen\s*share)\b/i,
    ],
  },
  {
    id: 'SE_DELIVERY_BILL_LURE',
    category: 'Everyday Pretext',
    mitreRef: 'Smishing Pretext Pattern',
    severity: 'medium',
    points: 1.5,
    title: 'Parcel / Challan / Utility Bill Pretext',
    detail: 'Uses common daily triggers (missed delivery, traffic challan, unpaid power/gas bill, expiring points) to force a quick click.',
    patterns: [
      /\b(package\s+(is\s+)?on\s+hold|delivery\s+(failed|attempt)|incomplete\s+address|parcel\s+(returned|held))\b/i,
      /\b(electricity\s+(bill|power)\s+(overdue|unpaid|cut|will\s+be\s+disconnected)|bill\s+not\s+updated|(gas|water)\s+connection\s+disconnected)\b/i,
      /\b(traffic\s+(e-?challan|challan|fine)|challan\s+(pending|unpaid|due)|credit\s+card\s+points?\s+(expiring|redeem))\b/i,
    ],
  },
  {
    id: 'SE_CRYPTO_JOB_TASK_SCAM',
    category: 'Financial Fraud',
    mitreRef: 'X-Force Consumer Fraud TTP',
    severity: 'high',
    points: 2.2,
    title: 'Job / Task / Crypto Airdrop Lure',
    detail: 'Promises easy daily earnings for simple tasks or requests wallet connection / seed phrases for fake crypto airdrops.',
    patterns: [
      /\b(part[- ]?time\s+job|work\s+from\s+home.{0,30}(daily|per\s+day|salary|income)|earn\s+(rs\.?|₹|\$)?\s*\d+.{0,20}(daily|per\s+day|weekly)|like\s+and\s+subscribe)\b/i,
      /\b(seed\s+phrase|recovery\s+phrase|connect\s+(your\s+)?wallet|airdrop\s+claim|guaranteed\s+(profit|return|roi))\b/i,
    ],
  },
  {
    id: 'SE_MALWARE_APK_LURE',
    category: 'Malware Delivery',
    mitreRef: 'T1204 (User Execution — Malicious File)',
    severity: 'critical',
    points: 2.5,
    title: 'Suspicious App / APK Sideloading Prompt',
    detail: 'Asks you to download or install an APK outside the official Google Play / App Store.',
    patterns: [
      /\b(install\s+(the\s+|this\s+)?(app|apk)|download\s+[^\s]*\.apk|enable\s+unknown\s+sources)\b/i,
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
