# X-Radar Consumer — Everyday Brand-Impersonation & Scam Threat Advisor

**Inspired by IBM X-Force Threat Intelligence** · Built for the **IBM SkillsBuild Cyber Agile 7-Day Mini-Project**

X-Radar Consumer brings enterprise threat-intelligence techniques (domain spoofing analysis, RDAP domain-age checks, TLS inspection, zero-execution redirect tracing, and MITRE ATT&CK social-engineering classification) to everyday life—helping normal people verify suspicious SMS, WhatsApp forwards, delivery links, and fake customer-care alerts in seconds.

---

## Why It Stands Out for IBM SkillsBuild

- **IBM X-Force Alignment:** Translates X-Force phishing & brand-abuse indicators into an explainable **0.0–10.0 Risk Score** for everyday citizens.
- **Zero-Execution Safe Probe:** Inspects DNS, TLS certificates, RDAP domain creation date, and HTTP `3xx` redirect hops *without* rendering or executing malicious page JavaScript (includes SSRF protection blocking private/localhost IPs).
- **MITRE ATT&CK Mapped Social Engineering:** Explains *why* a message is manipulative (artificial urgency, KYC/OTP harvesting, advance-fee bait, remote-support scams).
- **Family Scam Warning Card:** Generates a 1-click copyable WhatsApp/SMS alert so users can warn parents and friends immediately.
- **Offline-Resilient Live Demo:** Works both with live network checks and deterministic offline heuristics + 5 built-in everyday presets.

---

## Architecture

```text
Frontend (http://127.0.0.1:3000 — frontend/)
  ├── frontend/server.mjs (Static server + runtime-config.js)
  └── frontend/public/
        ├── index.html, styles/ (tokens, layout, components)
        └── src/ (api/, state/, components/, utils/, main.js)
                │
                ▼  REST + CORS
Backend API (http://127.0.0.1:4000 — backend/)
  ├── backend/src/server.mjs & app.mjs (CORS + /api/* router)
  ├── backend/src/controllers/analyzeController.mjs
  └── backend/src/services/
        ├── historyStore.mjs
        └── analyzer/
              ├── brandDetector.mjs    (Official allowlist, typosquatting, homoglyphs, risky TLDs)
              ├── scamNlp.mjs          (Urgency, KYC/OTP harvesting, advance-fee bait, fake helplines)
              ├── networkInspector.mjs (SSRF guard -> DNS, TLS cert, RDAP age, redirect trace)
              └── riskScorer.mjs       (0–10 Threat Score + Explainable Evidence + Family Warning Card)
```

---

## Quick Start (Zero External Dependencies)

Requires **Node.js 20+** (built and verified on Node.js 24).

```bash
# 1. Run automated unit & integration tests (backend, frontend, analyzer)
npm test

# 2. Start both separated Backend (4000) and Frontend (3000) servers
npm start

# Or run each service independently in separate terminals:
npm run start:backend   # http://127.0.0.1:4000
npm run start:frontend  # http://127.0.0.1:3000
```

Then open **http://127.0.0.1:3000** in your browser.

Full architecture, detection rules, scoring matrix, API reference, and Vercel deployment guide: [docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md).

---

## 7-Day IBM SkillsBuild Pitch Outline (5 Slides)

1. **Everyday Problem:** Why normal users fall for *"Bank KYC blocked"*, *"Parcel customs fee"*, and fake customer-care SMS scams.
2. **IBM X-Force Inspiration:** How enterprise threat intelligence (domain age, brand spoofing, TTP mapping) solves consumer smishing.
3. **Architecture & Safety:** Explain the 4-stage pipeline + SSRF guard + zero-execution link tracing.
4. **Live 60-Second Demo:** Click *Fake Bank KYC SMS* -> show `CRITICAL` score, explainable evidence, and copy the *Family Scam Warning Card* -> compare with *Official IBM SkillsBuild* (`LOW`).
5. **Future Roadmap:** Browser extension auto-banner, OCR screenshot scanning, and community threat-feed sharing.
