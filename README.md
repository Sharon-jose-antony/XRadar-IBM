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
User (URL / SMS / WhatsApp Text)
        │
        ▼
  POST /api/analyze (src/server.mjs)
        ├──► Brand & URL Detector (src/analyzer/brandDetector.mjs)
        │       └─ Official domain check, subdomain nesting, typosquatting, homoglyphs, risky TLDs
        ├──► Social Engineering Classifier (src/analyzer/scamNlp.mjs)
        │       └─ Urgency, KYC/OTP harvesting, advance-fee bait, fake helpline numbers
        ├──► Live Network Inspector (src/analyzer/networkInspector.mjs)
        │       └─ SSRF guard -> DNS lookup, TLS cert inspection, RDAP age, redirect trace
        └──► Risk Scorer & Alert Builder (src/analyzer/riskScorer.mjs)
                └─ 0–10 Threat Score + Explainable Evidence + Family Warning Card
```

---

## Quick Start (Zero External Dependencies)

Requires **Node.js 20+** (built and verified on Node.js 24).

```bash
# 1. Run automated unit & API tests (14 tests)
npm test

# 2. Start the web app
npm start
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
