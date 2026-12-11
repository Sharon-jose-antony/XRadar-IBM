/**
 * Brand Impersonation, Typosquatting & URL Obfuscation Detector
 * Inspired by IBM X-Force Phishing & Brand Abuse Threat Intelligence.
 */

export const PROTECTED_BRANDS = [
  {
    name: 'IBM',
    keywords: ['ibm', 'skillsbuild', 'qradar', 'watsonx'],
    officialDomains: ['ibm.com', 'skillsbuild.org'],
    category: 'Enterprise / Tech',
  },
  {
    name: 'State Bank of India (SBI)',
    keywords: ['sbi', 'onlinesbi', 'yonosbi', 'yono'],
    officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'],
    category: 'Banking',
  },
  {
    name: 'HDFC Bank',
    keywords: ['hdfc', 'hdfcbank'],
    officialDomains: ['hdfcbank.com'],
    category: 'Banking',
  },
  {
    name: 'ICICI Bank',
    keywords: ['icici', 'icicibank'],
    officialDomains: ['icicibank.com'],
    category: 'Banking',
  },
  {
    name: 'Axis Bank',
    keywords: ['axisbank'],
    officialDomains: ['axisbank.com'],
    category: 'Banking',
  },
  {
    name: 'Kotak Mahindra Bank',
    keywords: ['kotak', 'kotakbank'],
    officialDomains: ['kotak.com', 'kotakbank.com'],
    category: 'Banking',
  },
  {
    name: 'Chase',
    keywords: ['jpmorgan', 'chasebank'],
    officialDomains: ['chase.com', 'jpmorganchase.com'],
    category: 'Banking',
  },
  {
    name: 'Bank of America',
    keywords: ['bankofamerica', 'bofa'],
    officialDomains: ['bankofamerica.com'],
    category: 'Banking',
  },
  {
    name: 'HSBC',
    keywords: ['hsbc'],
    officialDomains: ['hsbc.com', 'hsbc.co.uk', 'hsbc.co.in'],
    category: 'Banking',
  },
  {
    name: 'Citibank',
    keywords: ['citibank'],
    officialDomains: ['citi.com', 'citibank.com'],
    category: 'Banking',
  },
  {
    name: 'PayPal',
    keywords: ['paypal'],
    officialDomains: ['paypal.com', 'paypal.me'],
    category: 'Payments',
  },
  {
    name: 'Paytm',
    keywords: ['paytm'],
    officialDomains: ['paytm.com', 'paytm.in'],
    category: 'Payments',
  },
  {
    name: 'PhonePe',
    keywords: ['phonepe'],
    officialDomains: ['phonepe.com'],
    category: 'Payments',
  },
  {
    name: 'Razorpay',
    keywords: ['razorpay'],
    officialDomains: ['razorpay.com'],
    category: 'Payments',
  },
  {
    name: 'Binance',
    keywords: ['binance'],
    officialDomains: ['binance.com', 'binance.us'],
    category: 'Crypto / Finance',
  },
  {
    name: 'Coinbase',
    keywords: ['coinbase'],
    officialDomains: ['coinbase.com'],
    category: 'Crypto / Finance',
  },
  {
    name: 'Amazon',
    keywords: ['amazon', 'amzn'],
    officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amzn.to'],
    category: 'E-Commerce',
  },
  {
    name: 'Flipkart',
    keywords: ['flipkart'],
    officialDomains: ['flipkart.com'],
    category: 'E-Commerce',
  },
  {
    name: 'India Post / SpeedPost',
    keywords: ['indiapost', 'speedpost'],
    officialDomains: ['indiapost.gov.in'],
    category: 'Logistics',
  },
  {
    name: 'FedEx / DHL',
    keywords: ['fedex', 'dhl'],
    officialDomains: ['fedex.com', 'dhl.com'],
    category: 'Logistics',
  },
  {
    name: 'USPS / UPS',
    keywords: ['usps', 'ups'],
    officialDomains: ['usps.com', 'ups.com'],
    category: 'Logistics',
  },
  {
    name: 'Google',
    keywords: ['google', 'gmail', 'youtube'],
    officialDomains: ['google.com', 'accounts.google.com', 'gmail.com', 'youtube.com', 'youtu.be'],
    category: 'Tech / Identity',
  },
  {
    name: 'Microsoft',
    keywords: ['microsoft', 'office365', 'outlook', 'onedrive'],
    officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
    category: 'Tech / Identity',
  },
  {
    name: 'Apple',
    keywords: ['apple', 'icloud'],
    officialDomains: ['apple.com', 'icloud.com'],
    category: 'Tech / Identity',
  },
  {
    name: 'Netflix',
    keywords: ['netflix'],
    officialDomains: ['netflix.com'],
    category: 'Streaming',
  },
  {
    name: 'WhatsApp',
    keywords: ['whatsapp'],
    officialDomains: ['whatsapp.com', 'wa.me'],
    category: 'Messaging',
  },
  {
    name: 'Meta / Instagram / Facebook',
    keywords: ['facebook', 'instagram'],
    officialDomains: ['facebook.com', 'fb.com', 'instagram.com', 'meta.com'],
    category: 'Social',
  },
  {
    name: 'Telegram',
    keywords: ['telegram'],
    officialDomains: ['telegram.org', 't.me'],
    category: 'Messaging',
  },
  {
    name: 'LinkedIn',
    keywords: ['linkedin'],
    officialDomains: ['linkedin.com'],
    category: 'Social / Career',
  },
  {
    name: 'Adobe / DocuSign',
    keywords: ['adobe', 'docusign'],
    officialDomains: ['adobe.com', 'docusign.com', 'docusign.net'],
    category: 'Enterprise / Docs',
  },
];

const RISKY_TLDS = new Set([
  'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq',
  'icu', 'buzz', 'rest', 'work', 'fit', 'loan', 'zip', 'mov',
  'cfd', 'sbs', 'quest', 'cam', 'monster', 'shop', 'online', 'site',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
  'is.gd', 'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 'tiny.cc',
]);

const ABUSED_HOSTING_DOMAINS = new Set([
  'forms.gle', 'sites.google.com', 'docs.google.com',
  'wixsite.com', 'weebly.com', 'blogspot.com',
  'github.io', 'pages.dev', 'vercel.app', 'netlify.app',
  'ngrok-free.app', 'ngrok.io', 'trycloudflare.com', 'web.app', 'firebaseapp.com',
]);

// Common legitimate English words / benign domains that happen to be edit-distance 1-2 from brand names
const COMMON_WORDS_ALLOWLIST = new Set([
  'mail', 'email', 'apply', 'ample', 'maple', 'table', 'april', 'agile', 'small', 'trail',
  'zoho', 'sony', 'yoga', 'zone', 'mono', 'tone', 'done', 'bond', 'solo', 'payday',
  'amen', 'main', 'zoom', 'chat', 'city', 'caps', 'plus', 'apps', 'fable', 'cable',
]);

const HOMOGLYPH_MAP = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
  'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'ӏ': 'l', '０': '0', '１': '1',
};

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.in', 'co.uk', 'org.in', 'gov.in', 'net.in', 'ac.in', 'com.au', 'co.jp', 'bank.in',
]);

const EXECUTABLE_EXT_REGEX = /\.(apk|exe|msi|bat|cmd|scr|vbs|ps1|dmg|iso|jar)(?:$|[?#])/i;
const SUSPICIOUS_PATH_REGEX = /\/(login|signin|sign-in|verify|verification|kyc|re-kyc|update|otp|password|reset-password|webscr|banking|wallet|refund|claim|billing|account-locked|security-check)\b/i;

export function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function getRegistrableDomain(hostname) {
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  if (!host || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function normalizeLookalikes(str) {
  let out = '';
  for (const ch of str.toLowerCase()) {
    out += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return out
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function parseUrlSafely(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  let candidate = rawUrl.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `http://${candidate}`;
  }
  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname || !parsed.hostname.includes('.')) return null;
    if (!/^[a-z0-9.-]+$/i.test(parsed.hostname) && !parsed.hostname.startsWith('xn--')) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function extractUrlsFromText(text) {
  if (!text) return [];
  const regex = /(?:https?:\/\/[^\s<>"')\]]+|(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s<>"')\]]*)?)/gi;
  const matches = text.match(regex) || [];
  const unique = [];
  const seen = new Set();
  for (const raw of matches) {
    const cleaned = raw.replace(/[.,!?;:'"]+$/, '');
    const parsed = parseUrlSafely(cleaned);
    if (parsed && !seen.has(parsed.href)) {
      seen.add(parsed.href);
      unique.push({ raw: cleaned, url: parsed });
    }
  }
  return unique;
}

function matchesKeywordInText(text, kw) {
  if (kw.length <= 3) {
    return new RegExp(`(^|[^a-z0-9])${kw}([^a-z0-9]|$)`, 'i').test(text);
  }
  return text.includes(kw);
}

function isTyposquatToken(token, kw) {
  if (!token || token === kw || COMMON_WORDS_ALLOWLIST.has(token)) return false;

  const normToken = normalizeLookalikes(token);
  if (normToken === kw && kw.length >= 4) {
    return true;
  }

  if (kw.length < 5) return false;

  const rawDist = levenshtein(token, kw);
  const normDist = levenshtein(normToken, kw);

  if (rawDist === 1 || (normDist <= 1 && normToken !== token)) {
    return true;
  }

  if (kw.length >= 7 && rawDist === 2 && token[0] === kw[0] && Math.abs(token.length - kw.length) <= 1) {
    return true;
  }

  return false;
}

export function analyzeUrlStructure(rawUrl, fullMessageText = '') {
  const findings = [];
  const parsed = parseUrlSafely(rawUrl);

  if (!parsed) {
    return {
      valid: false,
      findings: [],
      hostname: null,
      registrableDomain: null,
      isShortener: false,
      isAbusedHosting: false,
      matchedBrand: null,
      isOfficialBrandDomain: false,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const registrableDomain = getRegistrableDomain(hostname);
  const tld = hostname.split('.').pop();
  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrableDomain);
  const isAbusedHosting = ABUSED_HOSTING_DOMAINS.has(hostname) || ABUSED_HOSTING_DOMAINS.has(registrableDomain);
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  if (parsed.username || parsed.password || rawUrl.includes('@')) {
    findings.push({
      id: 'URL_AT_OBFUSCATION',
      category: 'URL Obfuscation',
      severity: 'critical',
      points: 3.5,
      title: 'Credential-Prefix "@" Trick Detected',
      detail: 'URL contains "@" before the real host, a classic trick to disguise the true destination.',
    });
  }

  if (isIpHost) {
    findings.push({
      id: 'RAW_IP_HOST',
      category: 'Infrastructure',
      severity: 'high',
      points: 3.0,
      title: 'Raw IP Address Instead of Domain Name',
      detail: `Legitimate banks and services rarely ask consumers to log in via raw IP (${hostname}).`,
    });
  }

  if (parsed.protocol === 'http:') {
    findings.push({
      id: 'INSECURE_HTTP',
      category: 'Transport Security',
      severity: 'medium',
      points: 1.4,
      title: 'Unencrypted HTTP Link',
      detail: 'Traffic is not encrypted with HTTPS/TLS, exposing entered credentials or OTPs.',
    });
  }

  if (hostname.includes('xn--') || /[^\x00-\x7F]/.test(rawUrl)) {
    findings.push({
      id: 'HOMOGLYPH_PUNYCODE',
      category: 'Brand Spoofing',
      severity: 'critical',
      points: 3.8,
      title: 'IDN Homoglyph / Punycode Spoofing Risk',
      detail: `Domain "${hostname}" uses internationalized/lookalike characters often abused to mimic trusted brands.`,
    });
  }

  if (RISKY_TLDS.has(tld)) {
    findings.push({
      id: 'RISKY_TLD',
      category: 'Infrastructure',
      severity: 'medium',
      points: 1.6,
      title: `High-Abuse Top-Level Domain (.${tld})`,
      detail: `The ".${tld}" extension is heavily abused in disposable phishing campaigns.`,
    });
  }

  const subdomainDepth = hostname.split('.').length - registrableDomain.split('.').length;
  if (subdomainDepth >= 2) {
    findings.push({
      id: 'DEEP_SUBDOMAIN',
      category: 'URL Obfuscation',
      severity: 'medium',
      points: 1.5,
      title: 'Suspicious Subdomain Nesting',
      detail: `Uses ${subdomainDepth} subdomain levels to push the real domain ("${registrableDomain}") out of view.`,
    });
  }

  if (isShortener) {
    findings.push({
      id: 'URL_SHORTENER',
      category: 'URL Obfuscation',
      severity: 'medium',
      points: 1.2,
      title: `Shortened URL (${registrableDomain}) Hides Final Destination`,
      detail: 'Attackers use link shorteners in SMS/WhatsApp to mask phishing domains.',
    });
  }

  if (EXECUTABLE_EXT_REGEX.test(pathAndQuery)) {
    findings.push({
      id: 'MALWARE_DOWNLOAD_LINK',
      category: 'Malware Delivery',
      severity: 'critical',
      points: 4.0,
      title: 'Direct Executable / Mobile APK Download Link',
      detail: 'Link points directly to an installable app or executable file (.apk/.exe), commonly used in banking/challan malware scams.',
    });
  }

  if (isAbusedHosting) {
    findings.push({
      id: 'ABUSED_HOSTING_PLATFORM',
      category: 'Infrastructure',
      severity: 'medium',
      points: 0.9,
      title: `Hosted on Free Form / Static Platform (${hostname})`,
      detail: 'Phishers frequently abuse free form builders and static-hosting subdomains to bypass spam filters.',
    });
  }

  let officialBrand = null;
  for (const brand of PROTECTED_BRANDS) {
    const officialMatch = brand.officialDomains.some(
      (official) => registrableDomain === official || hostname === official || hostname.endsWith(`.${official}`)
    );
    if (officialMatch) {
      officialBrand = brand;
      break;
    }
  }

  let matchedBrand = officialBrand ? officialBrand.name : null;
  const isOfficialBrandDomain = Boolean(officialBrand);

  if (!isOfficialBrandDomain && SUSPICIOUS_PATH_REGEX.test(pathAndQuery)) {
    findings.push({
      id: 'SUSPICIOUS_AUTH_PATH',
      category: 'URL Obfuscation',
      severity: 'medium',
      points: 0.8,
      title: 'Credential / Verification Keywords in URL Path',
      detail: `URL path ("${parsed.pathname}") references login, KYC, OTP, or billing verification.`,
    });
  }

  const messageLower = (fullMessageText || '').toLowerCase();
  const hostCore = registrableDomain.split('.')[0];
  const hostTokens = [hostCore, ...hostCore.split('-').filter((t) => t.length >= 4)];
  const normHostCore = normalizeLookalikes(hostCore);

  for (const brand of PROTECTED_BRANDS) {
    if (officialBrand && brand.name === officialBrand.name) {
      continue;
    }

    const keywordInHost = !isOfficialBrandDomain && brand.keywords.some((kw) => matchesKeywordInText(hostname, kw));
    if (keywordInHost) {
      matchedBrand = brand.name;
      findings.push({
        id: 'BRAND_IMPERSONATION_DOMAIN',
        category: 'Brand Spoofing',
        severity: 'critical',
        points: 4.2,
        title: `Impersonates ${brand.name} on Unofficial Domain`,
        detail: `Domain "${registrableDomain}" contains "${brand.name}" keywords, but official ${brand.name} domains are: ${brand.officialDomains.join(', ')}.`,
      });
      break;
    }

    const typoHit = !isOfficialBrandDomain && brand.keywords.some((kw) => {
      if (hostTokens.some((token) => isTyposquatToken(token, kw))) return true;
      if (kw.length >= 5 && !hostCore.includes(kw) && normHostCore.includes(kw)) return true;
      return false;
    });

    if (typoHit) {
      matchedBrand = brand.name;
      findings.push({
        id: 'TYPOSQUATTING_DOMAIN',
        category: 'Brand Spoofing',
        severity: 'critical',
        points: 4.0,
        title: `Possible Typosquatting Targeting ${brand.name}`,
        detail: `"${registrableDomain}" looks visually similar to ${brand.name} (lookalike / typo variation).`,
      });
      break;
    }

    const keywordInPath = !isOfficialBrandDomain && brand.keywords.some((kw) => matchesKeywordInText(pathAndQuery, kw));
    if (keywordInPath) {
      matchedBrand = brand.name;
      findings.push({
        id: 'BRAND_IN_URL_PATH',
        category: 'Brand Spoofing',
        severity: 'high',
        points: 3.0,
        title: `References ${brand.name} Inside Unofficial URL Path`,
        detail: `URL path mimics ${brand.name} on an unrelated domain ("${registrableDomain}").`,
      });
      break;
    }

    const keywordInMessage = brand.keywords.some((kw) => matchesKeywordInText(messageLower, kw));
    if (keywordInMessage && (!isShortener || isOfficialBrandDomain)) {
      if (!officialBrand || officialBrand.name !== brand.name) {
        matchedBrand = brand.name;
        findings.push({
          id: 'BRAND_DOMAIN_MISMATCH',
          category: 'Brand Spoofing',
          severity: 'high',
          points: 3.0,
          title: `Message Claims ${brand.name}, Links to "${registrableDomain}"`,
          detail: `The message references ${brand.name}, but the link points to an unrelated domain (${registrableDomain}).`,
        });
        break;
      }
    }
  }

  return {
    valid: true,
    href: parsed.href,
    protocol: parsed.protocol,
    hostname,
    registrableDomain,
    tld,
    isShortener,
    isAbusedHosting,
    matchedBrand,
    isOfficialBrandDomain,
    findings,
  };
}
