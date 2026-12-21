#!/usr/bin/env python3
"""v2 Multimodal Phishing Triage Engine (Headers + URLs + TF-IDF/LogReg ML)."""

from __future__ import annotations

import argparse
import email
import json
import re
from email import policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
URGENCY_TERMS = {
    "urgent",
    "immediately",
    "suspended",
    "verify",
    "password",
    "24 hours",
    "cancel your order",
    "track your package",
    "unusual activity",
}

MODEL_PATH = Path(__file__).parent / "model.joblib"
_TEXT_MODEL = None


def load_text_model():
    global _TEXT_MODEL
    if _TEXT_MODEL is None and MODEL_PATH.exists():
        _TEXT_MODEL = joblib.load(MODEL_PATH)
    return _TEXT_MODEL


def defang_url(url: str) -> str:
    return url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def extract_domain(address: str) -> str:
    _, email_addr = parseaddr(address)
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return ""


def is_ip_host(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


def parse_eml(path: Path) -> dict[str, Any]:
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = str(msg.get("From", ""))
    reply_to_hdr = str(msg.get("Reply-To", ""))
    to_hdr = str(msg.get("To", ""))
    subject = str(msg.get("Subject", ""))
    auth_results = str(msg.get("Authentication-Results", "")).lower()

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                body += part.get_content() + "\n"
    else:
        body = str(msg.get_content())

    urls = sorted(set(URL_REGEX.findall(body)))

    return {
        "file": path.name,
        "from": from_hdr,
        "from_domain": extract_domain(from_hdr),
        "reply_to": reply_to_hdr,
        "reply_to_domain": extract_domain(reply_to_hdr),
        "to": to_hdr,
        "subject": subject,
        "auth_results": auth_results,
        "body": body.strip(),
        "urls": urls,
    }


def score_headers(parsed: dict[str, Any]) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []

    if parsed["reply_to_domain"] and parsed["from_domain"] != parsed["reply_to_domain"]:
        score += 25
        reasons.append(
            f"From/Reply-To domain mismatch ({parsed['from_domain']} vs {parsed['reply_to_domain']})"
        )

    auth = parsed["auth_results"]
    if "spf=fail" in auth or "spf=softfail" in auth:
        score += 20
        reasons.append("SPF check failed")
    if "dkim=fail" in auth:
        score += 15
        reasons.append("DKIM check failed")
    if "dmarc=fail" in auth:
        score += 20
        reasons.append("DMARC check failed")

    if not parsed["to"].strip():
        score += 10
        reasons.append("Missing To header (possible BCC delivery)")

    return score, reasons


def score_urls(urls: list[str]) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []

    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        if is_ip_host(host):
            score += 25
            reasons.append(f"URL uses raw IP address: {defang_url(url)}")
        if host in SHORTENERS:
            score += 15
            reasons.append(f"Shortened URL detected: {defang_url(url)}")
        if host.startswith("xn--"):
            score += 20
            reasons.append(f"Punycode domain detected: {defang_url(url)}")

    return score, reasons


def ml_text_score_stub(subject: str, body: str) -> tuple[int, list[str]]:
    """Fallback keyword heuristic if model.joblib is missing."""
    text = f"{subject} {body}".lower()
    hits = sorted(term for term in URGENCY_TERMS if term in text)
    score = min(len(hits) * 6, 30)
    reasons = [f"Urgency/lure terms matched: {', '.join(hits)}"] if hits else []
    return score, reasons


def ml_text_score(subject: str, body: str) -> tuple[int, list[str], float | None]:
    model = load_text_model()
    if model is None:
        score, reasons = ml_text_score_stub(subject, body)
        return score, reasons, None

    text = f"{subject}\n{body}".strip()
    phish_prob = float(model.predict_proba([text])[0][1])
    score = round(phish_prob * 30)
    return score, [f"TF-IDF + LogReg phishing probability: {phish_prob:.2f}"], phish_prob


def triage_email(path: Path) -> dict[str, Any]:
    parsed = parse_eml(path)
    h_score, h_reasons = score_headers(parsed)
    u_score, u_reasons = score_urls(parsed["urls"])
    t_score, t_reasons, text_prob = ml_text_score(parsed["subject"], parsed["body"])

    total_score = min(h_score + u_score + t_score, 100)
    if total_score >= 60:
        verdict = "HIGH_RISK_PHISH"
    elif total_score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOW_RISK"

    return {
        "file": parsed["file"],
        "subject": parsed["subject"],
        "verdict": verdict,
        "risk_score": total_score,
        "ml_text_probability": round(text_prob, 4) if text_prob is not None else None,
        "breakdown": {
            "header_score": h_score,
            "url_score": u_score,
            "text_score": t_score,
        },
        "signals": h_reasons + u_reasons + t_reasons,
        "defanged_urls": [defang_url(u) for u in parsed["urls"]],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Triage .eml files for phishing indicators.")
    parser.add_argument("-i", "--input", type=Path, required=True, help="Path to .eml file or folder")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON report path")
    args = parser.parse_args()

    targets = [args.input] if args.input.is_file() else sorted(args.input.glob("*.eml"))
    if not targets:
        print(f"No .eml files found at: {args.input}")
        return 1

    results = [triage_email(p) for p in targets]
    for r in results:
        print(f"[{r['verdict']}] Score: {r['risk_score']}/100 | {r['file']} | {r['subject']}")
        for sig in r["signals"]:
            print(f"  - {sig}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON report: {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
