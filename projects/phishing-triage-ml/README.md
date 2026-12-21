# Multimodal Phishing Triage Engine (`phishing-triage-ml`)

A hybrid Python CLI tool that triages raw `.eml` files by combining **deterministic header & URL heuristics** with a **TF-IDF + Logistic Regression** text classifier. Outputs a prioritized terminal summary and a structured JSON report with defanged URLs.

## Features
- **Header Analysis:** Flags `From`/`Reply-To` domain mismatches, failed `SPF`/`DKIM`/`DMARC` checks in `Authentication-Results`, and missing `To` headers (possible BCC delivery).
- **URL Analysis & Defanging:** Extracts links from email bodies, flags raw IP hosts, known URL shorteners, and Punycode domains (`xn--`), and defangs all URLs in reports (`hxxp://`, `[.]`).
- **ML Text Scoring (v2):** Uses a `scikit-learn` `TfidfVectorizer` (unigrams + bigrams) + `LogisticRegression` pipeline (`model.joblib`) to estimate phishing probability from the subject and body, falling back to a keyword heuristic if `model.joblib` is absent.
- **Risk Scoring & Verdicts:** Combines header, URL, and text scores into a 0–100 risk score mapped to `LOW_RISK` (< 30), `SUSPICIOUS` (30–59), or `HIGH_RISK_PHISH` (≥ 60).

## Setup
Install the required dependencies for the ML pipeline:
```powershell
py -3 -m pip install scikit-learn joblib
