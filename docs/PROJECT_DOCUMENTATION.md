# X-Radar Consumer — Complete Project Documentation

**Everyday Brand-Impersonation & Scam Threat Advisor**  
*Inspired by IBM X-Force Threat Intelligence · Built for the IBM SkillsBuild Cyber Agile 7-Day Mini-Project*

---

## 1. Executive Summary & Idea

Enterprise threat-intelligence platforms like **IBM X-Force** analyze phishing domains, domain age, TLS trust, redirect chains, and attacker Tactics, Techniques, and Procedures (TTPs) to protect organizations. Everyday consumers face the same attacks over SMS, WhatsApp, email, and social media—fake bank KYC warnings, parcel customs fees, RTO traffic-challan APKs, utility disconnection threats, and lookalike login links—without enterprise tools to verify them.

**X-Radar Consumer** translates those threat-intelligence techniques into a zero-dependency, fast, explainable web application that outputs:
- A **0.0–10.0 Risk Score** and clear verdict (**LOW**, **MEDIUM**, **HIGH**, **CRITICAL**)
- Plain-English **Explainable Threat Evidence** mapped to MITRE ATT&CK / X-Force indicators
- **Zero-Execution Infrastructure Inspection** (DNS, TLS certificate, RDAP domain age, HTTP redirect trace)
- A 1-click **Family Scam Warning Card** ready to paste into WhatsApp or SMS, plus downloadable JSON reports

---

## 2. System Architecture & File Map

```text
User Input (URL and/or SMS / WhatsApp / Email Text)
        │
        ▼
  POST /api/analyze (src/apiHandler.mjs ◄── src/server.mjs & api/[...path].mjs)
        ├──► 1. URL Extraction & Brand/Obfuscation Detector (src/analyzer/brandDetector.mjs)
        │       ├─ Multi-URL extraction (IPv4, IDN, @-tricks; excludes email addresses)
        │       ├─ Obfuscation, risky TLDs, malware extensions (.apk/.exe), auth paths
        │       └─ 30 protected brands: official allowlist, impersonation, Levenshtein + homoglyph typosquatting
        ├──► 2. Social Engineering NLP Classifier (src/analyzer/scamNlp.mjs)
        │       ├─ 7 MITRE ATT&CK / X-Force scam rules (urgency, KYC/OTP, fee bait, fake support, utility/challan, job/crypto, APK)
        │       └─ Callback phone number extraction
        ├──► 3. Zero-Execution Network Inspector (src/analyzer/networkInspector.mjs)
        │       ├─ SSRF guard (blocks localhost, .local, loopback, private IPv4/IPv6 before & after DNS)
        │       ├─ DNS resolution, TLS certificate inspection (port 443), RDAP domain age (rdap.org)
        │       └─ Manual redirect trace (up to 5 hops; cancels response bodies immediately)
        └──► 4. Risk Scorer & Redirect Re-Analyzer (src/analyzer/riskScorer.mjs)
                ├─ Re-analyzes final redirect destination if different from initial host
                ├─ Deduplicates findings, computes 0.0–10.0 score & verdict band
                └─ Builds Family Scam Warning Card & summary signals
```

| File | Responsibility |
| :--- | :--- |
| `src/server.mjs` | Zero-dependency Node.js HTTP server & static file host (`public/`) with path-traversal protection |
| `src/apiHandler.mjs` | Shared `/api/*` request router (`health`, `presets`, `history`, `analyze`) supporting both `node:http` streams and Vercel pre-parsed `req.body` |
| `api/[...path].mjs` | Vercel Serverless Function catch-all entry point for `/api/*` |
| `src/analyzer/brandDetector.mjs` | URL parsing/extraction, registrable domain resolver, homoglyph/leet normalization, Levenshtein typosquatting, and 30 protected brand checks |
| `src/analyzer/scamNlp.mjs` | Regex-based social engineering TTP classifier and callback phone extractor |
| `src/analyzer/networkInspector.mjs` | SSRF-guarded live DNS, TLS, RDAP, and zero-execution HTTP redirect tracer |
| `src/analyzer/riskScorer.mjs` | Multi-URL aggregation, redirect-destination re-analysis, score capping, verdict classification, and warning card builder |
| `src/analyzer/presets.mjs` | 5 built-in 1-click consumer scam and safe-reference demo presets |
| `public/index.html`, `public/app.js`, `public/styles.css` | Dark IBM-inspired interactive UI, evidence cards, network/RDAP/TLS/redirect panel, clipboard copy, JSON export, and session feed |
| `tests/analyzer.test.mjs` | Automated unit and integration tests using `node:test` (14 test cases) |

---

## 3. Detection Features & Scoring Rules

### 3.1 URL Obfuscation, Malware & Brand Spoofing (`src/analyzer/brandDetector.mjs`)

| Rule ID | Category | Points | Trigger Logic |
| :--- | :--- | :---: | :--- |
| `BRAND_IMPERSONATION_DOMAIN` | Brand Spoofing | `+4.2` | Protected brand keyword appears in hostname on an unofficial domain |
| `TYPOSQUATTING_DOMAIN` | Brand Spoofing | `+4.0` | Lookalike substitution (`0->o`, `1->l`, `3->e`, `5->s`, `rn->m`, `vv->w`, Cyrillic homoglyphs) or Levenshtein distance match against protected brand tokens (with short-word false-positive guards) |
| `MALWARE_DOWNLOAD_LINK` | Malware Delivery | `+4.0` | URL path ends with executable/sideloadable extensions (`.apk`, `.exe`, `.msi`, `.bat`, `.scr`, `.vbs`, `.ps1`, `.dmg`, `.iso`, `.jar`) |
| `HOMOGLYPH_PUNYCODE` | Brand Spoofing | `+3.8` | Hostname contains `xn--` punycode or non-ASCII characters |
| `URL_AT_OBFUSCATION` | URL Obfuscation | `+3.5` | Credential-prefix `@` in URL disguising real destination host |
| `RAW_IP_HOST` | Infrastructure | `+3.0` | Raw IPv4 address used instead of a domain name |
| `BRAND_IN_URL_PATH` | Brand Spoofing | `+3.0` | Protected brand keyword appears inside URL path/query on an unofficial domain |
| `BRAND_DOMAIN_MISMATCH` | Brand Spoofing | `+3.0` | Message claims a protected brand while linking to an unrelated domain (including abused form hosts) |
| `RISKY_TLD` | Infrastructure | `+1.6` | Top-level domain in high-abuse list (`.xyz`, `.top`, `.click`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.icu`, `.buzz`, `.rest`, `.work`, `.fit`, `.loan`, `.zip`, `.mov`, `.cfd`, `.sbs`, `.quest`, `.cam`, `.monster`, `.shop`, `.online`, `.site`) |
| `DEEP_SUBDOMAIN` | URL Obfuscation | `+1.5` | 2 or more subdomain levels beyond the registrable domain |
| `INSECURE_HTTP` | Transport Security | `+1.4` | Unencrypted `http://` link |
| `URL_SHORTENER` | URL Obfuscation | `+1.2` | Known link shortener (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `buff.ly`, `rb.gy`, `cutt.ly`, `shorturl.at`, `rebrand.ly`, `tiny.cc`) |
| `ABUSED_HOSTING_PLATFORM` | Infrastructure | `+0.9` | Hosted on commonly abused free form/static sites (`forms.gle`, `docs.google.com`, `sites.google.com`, `wixsite.com`, `weebly.com`, `blogspot.com`, `github.io`, `pages.dev`, `vercel.app`, `netlify.app`, `ngrok-free.app`, `trycloudflare.com`, `web.app`, `firebaseapp.com`) |
| `SUSPICIOUS_AUTH_PATH` | URL Obfuscation | `+0.8` | Unofficial domain URL path contains `/login`, `/signin`, `/verify`, `/kyc`, `/update`, `/otp`, `/password`, `/banking`, `/wallet`, `/refund`, `/claim`, etc. |

**Protected Brands (30 entries):** IBM, SBI, HDFC Bank, ICICI Bank, Axis Bank, Kotak Mahindra Bank, Chase, Bank of America, HSBC, Citibank, PayPal, Paytm, PhonePe, Razorpay, Binance, Coinbase, Amazon, Flipkart, India Post / SpeedPost, FedEx / DHL, USPS / UPS, Google, Microsoft, Apple, Netflix, WhatsApp, Meta / Instagram / Facebook, Telegram, LinkedIn, Adobe / DocuSign.

### 3.2 Social Engineering & Scam NLP (`src/analyzer/scamNlp.mjs`)

| Rule ID | MITRE / X-Force Ref | Points | Detects |
| :--- | :--- | :---: | :--- |
| `SE_CREDENTIAL_KYC_HARVEST` | `T1598 (Phishing for Information)` | `+2.5` | KYC/PAN/Aadhaar/SSN updates, OTP/PIN/CVV/password/seed-phrase requests, identity/billing verification lures |
| `SE_MALWARE_APK_LURE` | `T1204 (User Execution — Malicious File)` | `+2.5` | Prompts to download/install `.apk` files or enable unknown sources |
| `SE_ADVANCE_FEE_BAIT` | `X-Force Financial Fraud TTP` | `+2.2` | Customs/redelivery/processing fees, lottery/prize/cashback/tax-refund claims |
| `SE_CRYPTO_JOB_TASK_SCAM` | `X-Force Consumer Fraud TTP` | `+2.2` | Part-time/WFH daily-income task scams, wallet-connect/airdrop/seed-phrase lures |
| `SE_ARTIFICIAL_URGENCY` | `T1566 (Phishing — Urgency Pressure)` | `+2.0` | Time pressure, unusual sign-in alerts, account/card/SIM blocked/suspended/limited threats |
| `SE_FAKE_SUPPORT_CHANNEL` | `T1583 (Acquire Infrastructure)` | `+2.0` | Unverified helpline/WhatsApp/Telegram support numbers and remote-access apps (`AnyDesk`, `TeamViewer`, `QuickSupport`, `RustDesk`, `UltraViewer`) |
| `SE_DELIVERY_BILL_LURE` | `Smishing Pretext Pattern` | `+1.5` | Missed delivery/incomplete address, overdue electricity/gas/water bills, traffic e-challan, expiring card points |
| `SE_PHONE_IN_SCAM_MSG` | `Fake Customer Care` | `+0.8` | 8+ digit callback phone numbers detected alongside any scam rule |

### 3.3 Zero-Execution Live Network Inspection (`src/analyzer/networkInspector.mjs`)

All network operations enforce a `5000 ms` timeout and **never render or execute remote JavaScript/HTML**.

| Rule ID | Points | Condition |
| :--- | :---: | :--- |
| `NEWLY_REGISTERED_DOMAIN` | `+3.2` | RDAP registration age `< 30` days |
| `TLS_EXPIRED` | `+2.0` | TLS certificate `validTo` is in the past |
| `TLS_UNTRUSTED` | `+2.0` | TLS certificate is self-signed or not trusted by root CAs |
| `MULTI_HOP_REDIRECT` | `+1.3` | `>= 2` HTTP `3xx` redirects in chain (max 5 hops) |
| `YOUNG_DOMAIN` | `+1.2` | RDAP registration age between `30` and `179` days |
| `DNS_UNRESOLVED` | `+1.0` | Domain failed DNS resolution (`addresses` empty with `dnsError`) |

**SSRF Safety Guard:** `isPrivateOrLocalIp` and `resolveSafeAddress` block `localhost`, `.local`, IPv6 loopback/link-local/ULA (`::1`, `fe80:`, `fc*`, `fd*`), and IPv4 private/reserved ranges (`0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`) both before connecting and after DNS resolution on every redirect hop.

### 3.4 Verdict Classification (`src/analyzer/riskScorer.mjs`)

| Score Range | Level | Label |
| :---: | :--- | :--- |
| `7.5 – 10.0` | `CRITICAL` | Likely Scam / Phishing |
| `5.0 – 7.4` | `HIGH` | High Risk — Treat as Suspicious |
| `2.5 – 4.9` | `MEDIUM` | Caution — Verify Independently |
| `0.0 – 2.4` | `LOW` | Low Risk / Looks Legitimate |

- **Official Brand Baseline:** When all analyzed URLs belong to verified official brand domains and there are zero brand mismatches, social-engineering flags, or network flags, the score is capped at `0.5` (`LOW`).
- **Clean Shortener Redirects:** When a URL shortener resolves cleanly to an official brand domain with no scam language or suspicious redirect findings, the score is capped at `1.5` (`LOW`).
- **Malicious Redirect Targets:** When a URL redirects to a different host, `analyzeUrlStructure` runs on the final destination and prefixes new findings with `[Redirect Target]`.

---

## 4. API Reference

| Method & Path | Description |
| :--- | :--- |
| `GET /api/health` | Returns `{ status: "ok", service: "x-radar-consumer" }` |
| `GET /api/presets` | Returns the 5 built-in 1-click demo presets (`DEMO_PRESETS`) |
| `GET /api/history` | Returns up to 10 most recent scans in the current server instance |
| `POST /api/analyze` | Accepts JSON `{ url?: string, message?: string, liveLookup?: boolean }` (max 16 KB) and returns full analysis, network telemetry, findings, and `familyAlertCard` |

---

## 5. Running Locally, Testing & Deploying

### Local Development & Tests
Requires **Node.js 20+** with zero external npm dependencies:

```bash
# Run all 14 automated unit & integration tests
npm test

# Start the local web server at http://127.0.0.1:3000
npm start
```

### Vercel Deployment
The repository is ready for Vercel (`public/` serves static UI assets, and `api/[...path].mjs` handles all `/api/*` serverless routes on Node.js 20+):
1. Import the GitHub repository (`Sharon-jose-antony/XRadar-IBM`) at https://vercel.com/new and click **Deploy**, or
2. Run `npx vercel login` followed by `npx vercel --prod --yes`.
