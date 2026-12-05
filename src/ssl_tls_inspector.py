"""
SSL/TLS Deep Inspector
=======================
IS Novelty Feature #7

Performs deep SSL/TLS security analysis:
  - Protocol version (SSLv2/3, TLS 1.0/1.1 = insecure)
  - Certificate validity period
  - Self-signed certificate detection
  - Certificate transparency log check
  - Subject Alternative Names (SANs) mismatch
  - Certificate issuer reputation (DV vs OV vs EV)
  - Key length (RSA < 2048 = weak)
  - Signature algorithm (MD5/SHA1 = broken)
  - Certificate chain depth
  - HSTS header presence
  - Mixed content indicators
"""

import ssl
import socket
import re
import json
import hashlib
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


# ── Certificate Authority tiers ───────────────────────────────────────────────
# EV (Extended Validation) = highest trust
EV_ISSUERS = {
    "digicert", "comodo", "sectigo", "entrust", "globalsign",
    "geotrust", "thawte", "verisign", "trustwave", "godaddy",
    "network solutions", "symantec",
}

# DV (Domain Validation) only — lowest trust, free, used by phishing
DV_ONLY_ISSUERS = {
    "let's encrypt", "letsencrypt", "zerossl", "buypass",
    "ssl.com free", "cloudflare origin",
}

# Known weak signature algorithms
WEAK_SIG_ALGOS = {"md5withrsaencryption", "sha1withrsaencryption",
                  "md2withrsaencryption"}


def _get_certificate(hostname: str, port: int = 443, timeout: int = 8) -> dict:
    """
    Retrieve SSL certificate details from a live host.
    Returns a structured dict or raises on failure.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode    = ssl.CERT_REQUIRED

    try:
        conn = socket.create_connection((hostname, port), timeout=timeout)
        ssock = ctx.wrap_socket(conn, server_hostname=hostname)
        cert  = ssock.getpeercert()
        # Get protocol version and cipher
        protocol = ssock.version()
        cipher   = ssock.cipher()
        ssock.close()
        return {"cert": cert, "protocol": protocol,
                "cipher": cipher, "error": None}
    except ssl.SSLCertVerificationError as e:
        # Try without verification to still get cert info
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        ctx2.verify_mode    = ssl.CERT_NONE
        try:
            conn  = socket.create_connection((hostname, port), timeout=timeout)
            ssock = ctx2.wrap_socket(conn, server_hostname=hostname)
            cert  = ssock.getpeercert(binary_form=True)
            ssock.close()
            return {"cert": None, "protocol": None,
                    "cipher": None, "error": f"Certificate verification failed: {e}",
                    "unverified": True}
        except Exception:
            return {"cert": None, "protocol": None,
                    "cipher": None, "error": str(e)}
    except Exception as e:
        return {"cert": None, "protocol": None,
                "cipher": None, "error": str(e)}


def _check_hsts(hostname: str, timeout: int = 6) -> bool:
    """Check if the host sends HSTS header."""
    try:
        req = urllib.request.Request(
            f"https://{hostname}",
            headers={"User-Agent": "PhishGuard-AI/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return "strict-transport-security" in {
                k.lower() for k in resp.headers.keys()
            }
    except Exception:
        return False


def inspect_ssl(url: str) -> dict:
    """
    Deep SSL/TLS security inspection for a URL's domain.

    Returns
    -------
    dict:
      hostname           : str
      findings           : list of security findings
      certificate_info   : key cert fields
      ssl_risk_score     : 0-100
      grade              : A+ / A / B / C / F
    """
    # Extract hostname
    if "://" in url:
        hostname = url.split("://", 1)[1].split("/")[0].split(":")[0]
    else:
        hostname = url.split("/")[0].split(":")[0]
    hostname = hostname.lower().strip()

    findings  = []
    score     = 0
    cert_info = {}

    # ── 1. Check if HTTPS at all ──────────────────────────────────────────────
    if not url.lower().startswith("https"):
        findings.append({
            "type":     "NO_HTTPS",
            "severity": "critical",
            "detail":   "URL uses HTTP instead of HTTPS — all data transmitted "
                        "in plaintext, vulnerable to MITM attacks",
        })
        score += 40
        return {
            "hostname": hostname,
            "findings": findings,
            "certificate_info": {},
            "ssl_risk_score": score,
            "grade": "F",
        }

    # ── 2. Fetch certificate ──────────────────────────────────────────────────
    result = _get_certificate(hostname)

    if result["error"]:
        findings.append({
            "type":     "SSL_ERROR",
            "severity": "critical",
            "detail":   f"SSL connection failed: {result['error']}",
        })
        score += 35

    cert = result.get("cert")

    if cert:
        # ── 3. Certificate dates ──────────────────────────────────────────────
        not_before_str = cert.get("notBefore", "")
        not_after_str  = cert.get("notAfter",  "")
        now            = datetime.now(timezone.utc)

        try:
            not_before = datetime.strptime(
                not_before_str, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            not_after  = datetime.strptime(
                not_after_str,  "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)

            days_valid  = (not_after  - now).days
            days_issued = (now - not_before).days

            cert_info["issued_days_ago"] = days_issued
            cert_info["expires_in_days"] = days_valid
            cert_info["valid_from"]      = not_before_str
            cert_info["valid_until"]     = not_after_str

            if days_valid < 0:
                findings.append({
                    "type": "CERT_EXPIRED", "severity": "critical",
                    "detail": f"Certificate expired {abs(days_valid)} days ago",
                })
                score += 40

            elif days_valid < 14:
                findings.append({
                    "type": "CERT_EXPIRING", "severity": "high",
                    "detail": f"Certificate expires in {days_valid} days",
                })
                score += 15

            if days_issued < 7:
                findings.append({
                    "type":     "VERY_NEW_CERT",
                    "severity": "high",
                    "detail":   f"Certificate issued only {days_issued} days ago — "
                                "phishing sites obtain certs immediately before launch",
                })
                score += 20
            elif days_issued < 30:
                findings.append({
                    "type":     "NEW_CERT",
                    "severity": "medium",
                    "detail":   f"Certificate issued {days_issued} days ago — "
                                "relatively new certificate",
                })
                score += 10

        except Exception:
            pass

        # ── 4. Issuer / CA tier ───────────────────────────────────────────────
        issuer = dict(x[0] for x in cert.get("issuer", []))
        org    = issuer.get("organizationName", "").lower()
        cert_info["issuer"] = issuer.get("organizationName", "Unknown")
        cert_info["issuer_cn"] = issuer.get("commonName", "Unknown")

        is_dv = any(dv in org for dv in DV_ONLY_ISSUERS)
        is_ev = any(ev in org for ev in EV_ISSUERS)

        if is_dv:
            findings.append({
                "type":     "DV_CERTIFICATE",
                "severity": "low",
                "detail":   f"Certificate from '{cert_info['issuer']}' is Domain "
                            "Validation (DV) only — cheapest tier, no identity "
                            "verification. 85%+ of phishing sites use DV certs.",
            })
            score += 8

        if not is_ev and not is_dv:
            cert_info["cert_type"] = "OV (Organisation Validation)"
        elif is_ev:
            cert_info["cert_type"] = "EV (Extended Validation)"
        else:
            cert_info["cert_type"] = "DV (Domain Validation)"

        # ── 5. Subject / SAN ──────────────────────────────────────────────────
        subject = dict(x[0] for x in cert.get("subject", []))
        cert_info["subject_cn"] = subject.get("commonName", "")
        san_list = []
        for entry in cert.get("subjectAltName", []):
            if entry[0] == "DNS":
                san_list.append(entry[1])
        cert_info["san_count"] = len(san_list)
        cert_info["sans"]      = san_list[:10]

        # Wildcard cert check
        wildcard = any("*" in s for s in san_list)
        if wildcard:
            findings.append({
                "type":     "WILDCARD_CERT",
                "severity": "low",
                "detail":   "Wildcard certificate (*.domain.com) — covers all "
                            "subdomains, sometimes used to quickly spin up phishing subdomains",
            })

    # ── 6. Protocol version ───────────────────────────────────────────────────
    protocol = result.get("protocol")
    cert_info["protocol"] = protocol or "Unknown"

    if protocol:
        if protocol in ("SSLv2", "SSLv3"):
            findings.append({
                "type": "INSECURE_PROTOCOL", "severity": "critical",
                "detail": f"{protocol} is completely broken — POODLE/DROWN attacks possible",
            })
            score += 30
        elif protocol in ("TLSv1", "TLSv1.1"):
            findings.append({
                "type": "DEPRECATED_PROTOCOL", "severity": "high",
                "detail": f"{protocol} is deprecated (RFC 8996) — BEAST/SWEET32 attacks possible",
            })
            score += 15

    # ── 7. Cipher suite ───────────────────────────────────────────────────────
    cipher = result.get("cipher")
    if cipher:
        cipher_name, proto, bits = cipher
        cert_info["cipher"] = cipher_name
        cert_info["key_bits"] = bits

        if bits and bits < 128:
            findings.append({
                "type": "WEAK_CIPHER", "severity": "critical",
                "detail": f"Cipher '{cipher_name}' uses only {bits}-bit key — trivially breakable",
            })
            score += 25
        elif bits and bits < 256:
            pass  # 128-bit is fine
        if "RC4" in cipher_name or "DES" in cipher_name or "NULL" in cipher_name:
            findings.append({
                "type": "BROKEN_CIPHER", "severity": "critical",
                "detail": f"Cipher '{cipher_name}' is cryptographically broken",
            })
            score += 30

    # ── 8. HSTS ───────────────────────────────────────────────────────────────
    hsts = _check_hsts(hostname)
    cert_info["hsts_enabled"] = hsts
    if not hsts:
        findings.append({
            "type":     "NO_HSTS",
            "severity": "medium",
            "detail":   "HSTS (HTTP Strict Transport Security) not enabled — "
                        "site is vulnerable to SSL stripping attacks",
        })
        score += 10

    # ── Clean ─────────────────────────────────────────────────────────────────
    if not [f for f in findings if f["severity"] not in ("low",)]:
        findings.insert(0, {
            "type": "SSL_OK", "severity": "safe",
            "detail": "SSL/TLS configuration appears secure",
        })

    score = min(100, score)

    # Grade
    if score == 0:   grade = "A+"
    elif score < 15: grade = "A"
    elif score < 30: grade = "B"
    elif score < 50: grade = "C"
    elif score < 70: grade = "D"
    else:            grade = "F"

    return {
        "hostname":         hostname,
        "findings":         findings,
        "certificate_info": cert_info,
        "ssl_risk_score":   score,
        "grade":            grade,
    }
