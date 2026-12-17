---
marp: true
theme: gaia
_class: lead
paginate: true
backgroundColor: #0f172a
color: #f8fafc
style: |
  section {
    font-family: 'Segoe UI', sans-serif;
    padding: 40px 60px;
  }
  h1 {
    color: #f43f5e;
  }
  h2 {
    color: #38bdf8;
    border-bottom: 2px solid #334155;
    padding-bottom: 8px;
  }
  strong {
    color: #fb7185;
  }
  ul {
    font-size: 22px;
    line-height: 1.6;
  }
  footer {
    font-size: 14px;
    color: #64748b;
  }
---

# PinGuard AI
### Automated Multimodal Threat Intelligence Platform
**Securing Visual Social Ecosystems from Phishing, Brand Masquerading, and Credential Harvesting**

*Engine Architecture: v1.4.0*

---

## 1. Problem Statement & Threat Landscape

* **Visual Lure Traps:** Scammers embed giveaways, crypto rewards, and discount claims inside media images to evade text-based filters.
* **Infrastructure Evasion:** Multi-hop link shorteners, dynamic redirects, and disposable domains bypass static reputation blacklists.
* **SOC Analysis Bottleneck:** Manual inspection of outbound landing pages exposes analyst endpoints to malware and delays triage.

---

## 2. High-Level Platform Architecture

* **Decoupled Architecture:** Asynchronous worker pipeline powered by FastAPI, SQLite persistence, and Playwright Chromium.
* **Dual Ingestion Paths:** Accepts both Pinterest Pin URLs and direct external target URLs.
* **Parallel Detection Engines:** Dispatches tasks across OCR extraction, RoBERTa NLP, WHOIS/SSL checks, logo verification, and headless sandboxing.
* **Automated SOC Action:** Generates incident tickets automatically for high-risk scores ($\ge 60$).

---

## 3. OCR & Linguistic Threat Extraction

* **Optical Character Recognition (OCR):** Extracts deceptive text embedded directly inside Pin image media using EasyOCR.
* **RoBERTa Transformer Engine:** Evaluates text through `roberta-phishing-email-detector` to calculate a contextual scam probability score.
* **Psychological Heuristic Filters:**
  * `FALSE_URGENCY`: Flags artificial pressure tactics (*"Act now!"*).
  * `GIVEAWAY_REWARD`: Identifies unrealistic financial lures (*"Free Gift Card"*).
  * `SECURITY_SPOOF`: Catches fake warnings (*"Account Suspended"*).

---

## 4. Brand Authentication & Computer Vision

* **Multi-Scale Pattern Matching:** OpenCV template matching identifies commercial trademarks across reference sets (PayPal, Amazon, CashApp, Shein).
* **Domain Cross-Referencing:** Validates detected logo identity against the resolved destination host.
* **Attribution Badges:**
  * **AUTHENTIC BRAND DOMAIN:** Genuine brand image matching its official web host.
  * **SPOOF MISMATCH (T1036.007):** Protected brand mark hosted on an unauthorized destination domain.

---

## 5. Dynamic Landing Page Sandbox

* **Headless Chromium Isolation:** Safely navigates outbound target links in an isolated browser instance without host risk.
* **Visual Telemetry:** Captures full-page viewport screenshots encoded as Base64 for safe console modal inspection.
* **DOM Form Introspection:**
  * Flags `<input type="password">` fields (**T1056.003**).
  * Detects credit card, CVV, and expiration date inputs.
  * Captures PII identity theft fields and hidden iframe layers.

---

## 6. LightGBM Risk Engine & SHAP Explainability

* **Multimodal Feature Fusion:** Ingests 14 technical vectors across domain age, TLS validity, VirusTotal flags, redirect hops, brand spoofing, and form harvesting.
* **Calibrated Risk Scoring:** Predicts an objective threat score from $0$ to $100$ with clear risk tiers (Benign, Suspicious, High Risk, Critical).
* **SHAP TreeExplainer Attribution:** Provides mathematical point-by-point explainability for every scoring factor (e.g., `+35.0 pts` for password harvester, `-3.1 pts` for clean vendor record).

---

## 7. MITRE ATT&CK Framework Correlation

* **T1036.007 (Masquerading):** Triggered when an authenticated brand mark appears on an unauthorized destination host.
* **T1056.003 (Web Portal Credential Capture):** Triggered by credential harvesting forms discovered during DOM inspection.
* **T1566.002 (Spearphishing Link):** Mapped when urgency/giveaway lures link to suspicious external infrastructure.
* **T1583.001 (Disposable Domains):** Flagged when WHOIS records indicate domain creation under 30 days old.

---

## 8. SOC Console & Active Learning Loop

* **Unified Investigation Console:** Modern web frontend featuring live screenshot previews, SHAP waterfalls, and MITRE cards.
* **AI Plain-English Summary:** Synthesizes technical indicators into an executive briefing with a one-click `.txt` report export.
* **Analyst Verification Endpoint:** SOC analysts submit True/False Positive reviews via `/api/v1/incidents/{id}/feedback`.
* **Continuous Warm-Start Retraining:** Appends validated samples to `feedback_dataset.jsonl` to fine-tune LightGBM weights over time.

---

## 9. Operational Impact & Future Roadmap

* **Measurable ROI:** Reduces phishing triage time from 15 minutes to under 5 seconds per Pin while eliminating analyst endpoint risk.
* **Audit Compliance:** Provides explainable SHAP logs and MITRE mappings for every automated decision.
* **Next-Phase Roadmap:**
  * **Dual-Sandboxing:** Mobile vs. desktop user-agent testing to bypass cloaking defenses.
  * **Decoy Auto-Filler:** Submits canary credentials to map exfiltration C2 endpoints.
  * **SIEM Forwarding:** Direct log ingestion into Splunk HEC and Microsoft Teams webhooks.