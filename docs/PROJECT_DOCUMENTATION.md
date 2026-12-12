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
Frontend (frontend/) — Static Web UI (Port 3000)
  ├── frontend/server.mjs                   # Dedicated static server & /runtime-config.js injector
  └── frontend/public/
        ├── index.html, runtime-config.js   # Entrypoint & same-origin fallback config
        ├── styles/                         # tokens.css, layout.css, components.css, main.css
        └── src/
              ├── main.js, config.js        # App bootstrap & API base URL resolver
              ├── api/threatApi.js          # REST client (/api/presets, /api/history, /api/analyze)
              ├── state/store.js            # UI session state
              ├── components/               # presetsBar, verdictCard, familyAlertCard, findingsPanel, networkPanel, historyPanel
              └── utils/dom.js              # DOM creation & visibility helpers
        │
        ▼  HTTP / CORS (POST /api/analyze, GET /api/presets, GET /api/history)
Backend (backend/) — Threat Intelligence REST API (Port 4000)
  ├── backend/src/server.mjs                # Dedicated HTTP API server (no static files)
  ├── backend/src/app.mjs                   # Shared /api/* router & CORS preflight (used by server.mjs & api/[...path].mjs)
  ├── backend/src/config/constants.mjs      # Ports, CORS origin, payload size & history limits
  ├── backend/src/utils/http.mjs            # CORS headers, sendJson, sendPreflight, readJsonBody
  ├── backend/src/controllers/analyzeController.mjs
  └── backend/src/services/
        ├── historyStore.mjs                # Bounded in-memory scan history
        └── analyzer/
              ├── brandDetector.mjs         # URL extraction, typosquatting, homoglyph & 30-brand checks
              ├── scamNlp.mjs               # 7 MITRE ATT&CK / X-Force scam rules & phone extraction
              ├── networkInspector.mjs      # SSRF-guarded DNS, TLS, RDAP & redirect trace
              ├── riskScorer.mjs            # Multi-URL scoring, redirect re-analysis & warning card
              └── presets.mjs               # 5 built-in consumer scam & safe-reference presets
```

| File / Directory | Responsibility |
| :--- | :--- |
| `backend/src/server.mjs` | Dedicated backend REST API server (`127.0.0.1:4000` by default; serves `/api/*` only) |
| `backend/src/app.mjs` | Shared `/api/*` router (`health`, `presets`, `history`, `analyze`) with CORS preflight support |
| `backend/src/config/constants.mjs` | Runtime ports, host, CORS origin, max payload bytes, and history limit |
| `backend/src/controllers/analyzeController.mjs` | Request validation, error mapping (`400`/`413`/`500`), and response handling |
| `backend/src/services/historyStore.mjs` | Bounded in-memory recent scan feed store |
| `backend/src/services/analyzer/*` | Core detection engine (`brandDetector`, `scamNlp`, `networkInspector`, `riskScorer`, `presets`) |
| `backend/src/utils/http.mjs` | CORS helpers, JSON responder, and `node:http` + Vercel body parser |
| `api/[...path].mjs` | Vercel Serverless Function catch-all entry point delegating to `backend/src/app.mjs` |
| `frontend/server.mjs` | Dedicated static frontend server (`127.0.0.1:3000` by default) with traversal protection & `/runtime-config.js` |
| `frontend/public/src/*` | Modular ES-module UI (`api/`, `state/`, `components/`, `utils/`, `main.js`, `config.js`) |
| `frontend/public/styles/*` | Split CSS layers (`tokens.css`, `layout.css`, `components.css`, `main.css`) |
| `scripts/dev.mjs` | Concurrent launcher running backend (`:4000`) and frontend (`:3000`) together |
| `vercel.json` | Vercel deployment config serving `frontend/public` alongside `api/[...path].mjs` |
| `tests/*.test.mjs` | Automated unit & integration tests across `analyzer.test.mjs`, `backend.test.mjs`, and `frontend.test.mjs` |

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
# Run all automated unit & integration tests (analyzer, backend, frontend)
npm test

# Start both separated Backend (4000) and Frontend (3000) servers
npm start

# Or run each service independently:
npm run start:backend
npm run start:frontend
```

### Vercel Deployment
The repository is ready for Vercel (`vercel.json` points static output to `frontend/public/`, and `api/[...path].mjs` handles all `/api/*` serverless routes via `backend/src/app.mjs` on Node.js 20+):
1. Import the GitHub repository (`Sharon-jose-antony/XRadar-IBM`) at https://vercel.com/new and click **Deploy**, or
2. Run `npx vercel login` followed by `npx vercel --prod --yes`.
