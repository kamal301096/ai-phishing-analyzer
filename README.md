# Hybrid AI Phishing Analyzer & Response Engine

A high-throughput, hybrid incident response prototype designed to optimize Security Operations Center (SOC) workflows. This system leverages a deterministic rule-based heuristic parser to filter telemetry vectors before utilizing an LLM reasoning engine for defensive playbook generation, fully mapped to ISO/IEC 42001 AI Governance controls.

## ⚙️ Architecture Design
The engine explicitly addresses token inflation and large language model hallucinations by operating a hybrid inspection pipeline:
1. **Deterministic Filter Layer (Python):** Automatically digests raw MIME `.eml` targets, extracts hidden transport paths, evaluates subdomain stacking structures, and scores threat characteristics using a weighted matrix.
2. **Local Threat Intel Cache Fallback:** Built with an internal signature cache to maintain operational resilience and bypass external WAF/Cloudflare API network drops gracefully.
3. **AI Contextual Reasoning Triage (Claude):** Uses highly structured engineered prompts to deliver targeted mitigation strategies, removing the computational cost of processing full raw multi-megabyte email layouts.

## 📊 Business ROI Framework
- **Manual Analysis Time:** ~15 minutes per email alert.
- **Automated Analysis Pipeline:** ~2 minutes per evaluation file.
- **Scale Impact:** Projected 108 hours of security analyst labor saved daily for an enterprise encountering 500 suspicious assets per day, reducing noise and false alarms by an estimated 40-60%.
- **Compliance Footprint:** Completely documents AI lifecycle parameters, data provenance, and human-in-the-loop safeguards under Annex A of the **ISO/IEC 42001:2023** standard.
