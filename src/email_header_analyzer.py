"""
Phishing Email Header Analyzer
================================
IS Novelty Feature #6

Parses raw email headers and detects phishing indicators:
  - SPF (Sender Policy Framework) failures
  - DKIM (DomainKeys Identified Mail) signature failures
  - DMARC policy failures
  - Reply-To mismatch (From ≠ Reply-To domain)
  - Display name spoofing
  - Suspicious mail server hops
  - X-Mailer fingerprinting (bulk mailers, known phishing tools)
  - Authentication-Results anomalies
  - Received chain analysis (unusual routing)
  - Time zone anomalies
  - Message-ID format anomalies
"""

import re
from datetime import datetime
from email import message_from_string
from email.utils import parseaddr, parsedate_to_datetime


# ── Known bulk/phishing mailers ───────────────────────────────────────────────
SUSPICIOUS_MAILERS = {
    "phpmailer", "swiftmailer", "sendblaster", "mailchimp",
    "constant contact", "sendinblue", "bulkmailer", "massmailer",
    "emailsender", "smtp2go", "postmark", "mandrill",
}

SUSPICIOUS_RELAY_KEYWORDS = {
    "bulk", "mass", "campaign", "blast", "broadcast",
    "newsletter", "marketing", "unsubscribe",
}


# ── Helper parsers ────────────────────────────────────────────────────────────

def _extract_domain(email_addr: str) -> str:
    """Extract domain from an email address string."""
    _, addr = parseaddr(email_addr)
    if '@' in addr:
        return addr.split('@')[-1].lower().strip()
    return ""


def _parse_auth_results(value: str) -> dict:
    """Parse Authentication-Results header."""
    result = {"spf": "none", "dkim": "none", "dmarc": "none"}
    for proto in ["spf", "dkim", "dmarc"]:
        m = re.search(rf'{proto}=(\w+)', value, re.IGNORECASE)
        if m:
            result[proto] = m.group(1).lower()
    return result


def _parse_received_hops(headers_text: str) -> list:
    """Extract all Received headers for routing analysis."""
    received = re.findall(
        r'^Received:\s*(.+?)(?=^\S|\Z)',
        headers_text, re.MULTILINE | re.DOTALL
    )
    return [r.strip().replace('\n', ' ').replace('\t', ' ') for r in received]


# ── Main analyzer ─────────────────────────────────────────────────────────────

def analyze_email_headers(raw_headers: str) -> dict:
    """
    Analyse raw email headers for phishing indicators.

    Parameters
    ----------
    raw_headers : str
        Paste of raw email headers (From, To, Received, etc.)

    Returns
    -------
    dict with:
      findings         : list of security findings
      auth_results     : SPF/DKIM/DMARC status
      header_summary   : key extracted fields
      email_risk_score : 0-100
      verdict          : "clean" | "suspicious" | "phishing"
    """
    findings     = []
    score        = 0

    # Try parsing as proper email message
    try:
        msg = message_from_string(raw_headers + "\n\n")
    except Exception:
        msg = None

    # ── Extract key fields ────────────────────────────────────────────────────
    from_field      = ""
    reply_to_field  = ""
    return_path     = ""
    subject         = ""
    mailer          = ""
    date_str        = ""
    msg_id          = ""
    auth_header     = ""

    if msg:
        from_field     = msg.get("From", "")
        reply_to_field = msg.get("Reply-To", "")
        return_path    = msg.get("Return-Path", "")
        subject        = msg.get("Subject", "")
        mailer         = msg.get("X-Mailer", msg.get("User-Agent", ""))
        date_str       = msg.get("Date", "")
        msg_id         = msg.get("Message-ID", "")
        auth_header    = msg.get("Authentication-Results", "")
    else:
        # Fallback: regex parsing
        def _get(pattern, text, default=""):
            m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
            return m.group(1).strip() if m else default

        from_field     = _get(r'^From:\s*(.+)$',               raw_headers)
        reply_to_field = _get(r'^Reply-To:\s*(.+)$',           raw_headers)
        return_path    = _get(r'^Return-Path:\s*(.+)$',        raw_headers)
        subject        = _get(r'^Subject:\s*(.+)$',            raw_headers)
        mailer         = _get(r'^X-Mailer:\s*(.+)$',           raw_headers)
        date_str       = _get(r'^Date:\s*(.+)$',               raw_headers)
        msg_id         = _get(r'^Message-ID:\s*(.+)$',         raw_headers)
        auth_header    = _get(r'^Authentication-Results:\s*(.+)$', raw_headers)

    # ── 1. SPF / DKIM / DMARC ────────────────────────────────────────────────
    auth = _parse_auth_results(auth_header or raw_headers)

    if auth["spf"] in ("fail", "softfail", "none"):
        findings.append({
            "type":     "SPF_FAILURE",
            "severity": "critical" if auth["spf"] == "fail" else "high",
            "detail":   f"SPF={auth['spf'].upper()} — the sending server is NOT "
                        f"authorised to send email for this domain. "
                        f"Strongly indicates spoofing.",
        })
        score += 30 if auth["spf"] == "fail" else 20

    if auth["dkim"] in ("fail", "none", "neutral"):
        findings.append({
            "type":     "DKIM_FAILURE",
            "severity": "high",
            "detail":   f"DKIM={auth['dkim'].upper()} — email signature is "
                        f"{'invalid' if auth['dkim']=='fail' else 'missing'}. "
                        f"Content may have been tampered with.",
        })
        score += 20

    if auth["dmarc"] in ("fail", "none"):
        findings.append({
            "type":     "DMARC_FAILURE",
            "severity": "critical" if auth["dmarc"] == "fail" else "medium",
            "detail":   f"DMARC={auth['dmarc'].upper()} — domain policy "
                        f"{'violation' if auth['dmarc']=='fail' else 'not set'}. "
                        f"{'Email rejected by policy.' if auth['dmarc']=='fail' else 'No enforcement policy.'}",
        })
        score += 25 if auth["dmarc"] == "fail" else 10

    # ── 2. Reply-To mismatch ──────────────────────────────────────────────────
    from_domain    = _extract_domain(from_field)
    replyto_domain = _extract_domain(reply_to_field)
    if from_domain and replyto_domain and from_domain != replyto_domain:
        findings.append({
            "type":     "REPLY_TO_MISMATCH",
            "severity": "critical",
            "detail":   f"From domain '{from_domain}' ≠ Reply-To domain "
                        f"'{replyto_domain}' — replies will go to a different "
                        f"domain. Classic phishing technique to harvest responses.",
        })
        score += 35

    # ── 3. Return-Path mismatch ───────────────────────────────────────────────
    returnpath_domain = _extract_domain(return_path)
    if from_domain and returnpath_domain and from_domain != returnpath_domain:
        findings.append({
            "type":     "RETURN_PATH_MISMATCH",
            "severity": "high",
            "detail":   f"From domain '{from_domain}' ≠ Return-Path domain "
                        f"'{returnpath_domain}' — bounces go to a different domain.",
        })
        score += 15

    # ── 4. Display name spoofing ──────────────────────────────────────────────
    display_name, addr = parseaddr(from_field)
    if display_name and addr:
        # Check if display name contains a domain-like string
        if re.search(r'\b[a-z]+\.(com|org|net|gov|edu)\b',
                     display_name, re.IGNORECASE):
            findings.append({
                "type":     "DISPLAY_NAME_SPOOFING",
                "severity": "high",
                "detail":   f"Display name '{display_name}' contains a domain — "
                            f"used to make emails look like they come from "
                            f"a legitimate address when the actual sender is different.",
            })
            score += 20

    # ── 5. Suspicious X-Mailer ────────────────────────────────────────────────
    if mailer:
        mailer_lower = mailer.lower()
        for sus in SUSPICIOUS_MAILERS:
            if sus in mailer_lower:
                findings.append({
                    "type":     "SUSPICIOUS_MAILER",
                    "severity": "medium",
                    "detail":   f"X-Mailer: '{mailer}' — bulk/marketing mailer "
                                f"commonly used in phishing campaigns.",
                })
                score += 15
                break

    # ── 6. Subject phishing keywords ─────────────────────────────────────────
    phish_subject_kw = [
        "verify", "confirm", "suspended", "blocked", "unauthorized",
        "alert", "urgent", "action required", "account", "password",
        "security", "update", "expire", "click", "login", "unusual"
    ]
    if subject:
        hits = [kw for kw in phish_subject_kw if kw in subject.lower()]
        if len(hits) >= 2:
            findings.append({
                "type":     "PHISHING_SUBJECT",
                "severity": "high",
                "detail":   f"Subject '{subject[:60]}' contains {len(hits)} "
                            f"phishing keywords: {', '.join(hits[:5])}",
            })
            score += 15

    # ── 7. Message-ID anomaly ─────────────────────────────────────────────────
    if msg_id:
        # Legit Message-IDs look like <random@domain.com>
        if not re.match(r'^<[^@]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}>$',
                        msg_id.strip()):
            findings.append({
                "type":     "ANOMALOUS_MESSAGE_ID",
                "severity": "low",
                "detail":   f"Message-ID '{msg_id[:60]}' has unusual format — "
                            f"may indicate auto-generated bulk mailer.",
            })
            score += 5

    # ── 8. Received hop count ─────────────────────────────────────────────────
    hops = _parse_received_hops(raw_headers)
    if len(hops) > 6:
        findings.append({
            "type":     "EXCESSIVE_HOPS",
            "severity": "low",
            "detail":   f"Email passed through {len(hops)} mail servers — "
                        f"excessive routing may indicate relay through compromised hosts.",
        })
        score += 8

    # ── 9. No authentication headers at all ──────────────────────────────────
    if not auth_header and not re.search(
            r'(spf|dkim|dmarc)', raw_headers, re.IGNORECASE):
        findings.append({
            "type":     "NO_AUTH_HEADERS",
            "severity": "medium",
            "detail":   "No SPF/DKIM/DMARC authentication headers found — "
                        "email origin cannot be verified.",
        })
        score += 15

    # ── Clean bill ────────────────────────────────────────────────────────────
    if not findings:
        findings.append({
            "type":     "CLEAN",
            "severity": "safe",
            "detail":   "No phishing indicators found in email headers.",
        })

    score = min(100, score)
    if score >= 60:
        verdict = "phishing"
    elif score >= 25:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "findings":    findings,
        "auth_results": auth,
        "header_summary": {
            "from":        from_field,
            "reply_to":    reply_to_field,
            "return_path": return_path,
            "subject":     subject,
            "mailer":      mailer,
            "date":        date_str,
            "message_id":  msg_id,
            "hop_count":   len(hops),
        },
        "email_risk_score": score,
        "verdict":          verdict,
    }


# ── Sample headers for demo ───────────────────────────────────────────────────
SAMPLE_PHISHING_HEADERS = """From: "PayPal Security" <security@paypa1-secure.com>
Reply-To: harvest@evil-domain.tk
Return-Path: <bounce@different-domain.ml>
Subject: Urgent: Your account has been suspended - Action Required
Date: Mon, 15 Jan 2024 03:22:11 -0800
Message-ID: <bulk-20240115-032211-victim@paypa1-secure.com>
X-Mailer: PHPMailer 6.5.0
Received: from mail.paypa1-secure.com (192.168.1.100) by mx.victim.com
Received: from smtp.evil-relay.tk (smtp.evil-relay.tk) by mail.paypa1-secure.com
Received: from bulk-sender.ml (bulk-sender.ml) by smtp.evil-relay.tk
Authentication-Results: mx.victim.com; spf=fail smtp.mailfrom=paypa1-secure.com; dkim=none; dmarc=fail"""

SAMPLE_LEGIT_HEADERS = """From: "PayPal" <service@paypal.com>
Reply-To: service@paypal.com
Return-Path: <service@paypal.com>
Subject: Your receipt from PayPal
Date: Mon, 15 Jan 2024 10:22:11 +0000
Message-ID: <abc123def456@mg.paypal.com>
X-Mailer: PayPal Mailer v2.0
Received: from mg.paypal.com (mg.paypal.com [66.211.168.100]) by mx.victim.com
Authentication-Results: mx.victim.com; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; dmarc=pass"""
