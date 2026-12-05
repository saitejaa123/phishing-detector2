"""
URL Obfuscation Decoder
========================
IS Novelty Feature #5

Attackers obfuscate phishing URLs to bypass filters. This module
detects and decodes multiple obfuscation techniques:

  1. Percent-encoding  (%70%61%79%70%61%6c → paypal)
  2. Double-encoding   (%2570%2561 → %70%61 → pa)
  3. Unicode escape    (\u0070\u0061\u0079 → pay)
  4. Hexadecimal IP    (0x7f000001 → 127.0.0.1)
  5. Octal IP          (0177.0.0.1 → 127.0.0.1)
  6. Integer IP        (2130706433 → 127.0.0.1)
  7. Base64 fragments  (cGF5cGFs → paypal)
  8. Punycode domain   (xn--pxsl.com → pаypal.com)
  9. Mixed case tricks (PaYpAl.CoM)
 10. Null byte inject  (%00 in URL path)
 11. Tab/newline inject(%09, %0a, %0d)
 12. Data URI scheme   (data:text/html;base64,...)
 13. URL shortener chains
"""

import re
import base64
import struct
import socket
import urllib.parse
from pathlib import Path


# ── Obfuscation signatures ────────────────────────────────────────────────────

OBFUSCATION_CHECKS = []

def _check(name, severity):
    """Decorator to register an obfuscation check."""
    def decorator(fn):
        OBFUSCATION_CHECKS.append((name, severity, fn))
        return fn
    return decorator


@_check("Percent-Encoding Obfuscation", "high")
def _pct_encoding(url):
    decoded = urllib.parse.unquote(url)
    if decoded != url:
        # Count how many chars were encoded
        encoded_chars = len(re.findall(r'%[0-9a-fA-F]{2}', url))
        if encoded_chars > 3:
            return (True,
                    f"{encoded_chars} percent-encoded characters found. "
                    f"Decoded fragment: '{decoded[:80]}'")
    return (False, None)


@_check("Double URL Encoding", "critical")
def _double_encoding(url):
    # %25 is an encoded % — indicates double encoding
    if '%25' in url.lower():
        once  = urllib.parse.unquote(url)
        twice = urllib.parse.unquote(once)
        return (True,
                f"Double-encoded URL detected. "
                f"First decode: '{once[:60]}' → Second: '{twice[:60]}'")
    return (False, None)


@_check("Hexadecimal IP Address", "critical")
def _hex_ip(url):
    pattern = re.compile(r'0x([0-9a-fA-F]{8})')
    match   = pattern.search(url)
    if match:
        hex_val = int(match.group(1), 16)
        ip = socket.inet_ntoa(struct.pack('>I', hex_val))
        return (True, f"Hex IP '{match.group(0)}' decodes to '{ip}'")
    return (False, None)


@_check("Octal IP Address", "critical")
def _octal_ip(url):
    pattern = re.compile(r'(0\d+)\.(0?\d+)\.(0?\d+)\.(0?\d+)')
    match   = pattern.search(url)
    if match:
        try:
            parts = [int(p, 8) if p.startswith('0') and len(p) > 1
                     else int(p) for p in match.groups()]
            ip = '.'.join(str(p) for p in parts)
            return (True, f"Octal IP '{match.group(0)}' decodes to '{ip}'")
        except Exception:
            pass
    return (False, None)


@_check("Integer (Decimal) IP Address", "critical")
def _decimal_ip(url):
    # Match a large integer where domain would be
    pattern = re.compile(r'(?:https?://|//)?(\d{8,10})(?:[/?#]|$)')
    match   = pattern.search(url)
    if match:
        try:
            val = int(match.group(1))
            if 16777216 <= val <= 4294967295:   # valid IPv4 range
                ip = socket.inet_ntoa(struct.pack('>I', val))
                return (True,
                        f"Integer IP '{match.group(1)}' decodes to '{ip}'")
        except Exception:
            pass
    return (False, None)


@_check("Punycode / IDN Homograph Domain", "high")
def _punycode(url):
    if 'xn--' in url.lower():
        try:
            decoded = url.encode('utf-8').decode('idna')
        except Exception:
            decoded = url
        return (True,
                f"Punycode domain detected — '{url[:60]}' may visually "
                f"impersonate a legitimate domain using non-ASCII characters")
    return (False, None)


@_check("Base64 Encoded Fragment", "high")
def _base64_fragment(url):
    # Look for base64-like strings of length >= 20
    pattern = re.compile(r'[A-Za-z0-9+/]{20,}={0,2}')
    for match in pattern.finditer(url):
        try:
            decoded = base64.b64decode(match.group() + '==').decode('utf-8', errors='ignore')
            if re.search(r'[a-z]{4,}', decoded):
                return (True,
                        f"Base64 fragment '{match.group()[:30]}' "
                        f"decodes to '{decoded[:50]}'")
        except Exception:
            continue
    return (False, None)


@_check("Null Byte Injection", "critical")
def _null_byte(url):
    if '%00' in url or '\x00' in url:
        return (True,
                "Null byte (%00) in URL — used to terminate strings in "
                "vulnerable parsers and bypass security filters")
    return (False, None)


@_check("Control Character Injection", "high")
def _control_chars(url):
    control = {'%09': 'TAB', '%0a': 'LF', '%0d': 'CR',
               '%08': 'BS',  '%0b': 'VT', '%0c': 'FF'}
    found = []
    for code, name in control.items():
        if code in url.lower():
            found.append(f"{name}({code})")
    if found:
        return (True,
                f"Control characters in URL: {', '.join(found)} — "
                "used to confuse URL parsers and evade filters")
    return (False, None)


@_check("Data URI Scheme", "critical")
def _data_uri(url):
    if re.match(r'^data\s*:', url.lower().strip()):
        return (True,
                "Data URI scheme detected — can embed and execute "
                "HTML/JavaScript directly in the browser without a server")
    return (False, None)


@_check("JavaScript/VBScript Scheme", "critical")
def _js_scheme(url):
    if re.match(r'^(javascript|vbscript)\s*:', url.lower().strip()):
        scheme = url.split(':')[0]
        return (True,
                f"'{scheme}:' scheme can execute arbitrary code "
                "directly in the browser — extremely dangerous")
    return (False, None)


@_check("Mixed Case Domain Obfuscation", "medium")
def _mixed_case(url):
    try:
        from urllib.parse import urlparse
        host = urlparse(url if '://' in url else 'http://'+url).netloc
        domain_part = host.split(':')[0]
        if (domain_part != domain_part.lower() and
                domain_part != domain_part.upper()):
            return (True,
                    f"Domain '{domain_part}' uses mixed case — "
                    "some older systems treat differently, used for obfuscation")
    except Exception:
        pass
    return (False, None)


@_check("Unicode Escape Sequences", "high")
def _unicode_escape(url):
    if re.search(r'\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}', url):
        try:
            decoded = url.encode('raw_unicode_escape').decode('unicode_escape')
            return (True,
                    f"Unicode/hex escape sequences detected — "
                    f"decoded: '{decoded[:60]}'")
        except Exception:
            return (True, "Unicode escape sequences detected in URL")
    return (False, None)


@_check("IP Address in URL", "high")
def _ip_in_url(url):
    ipv4 = re.compile(
        r'(?:https?://|//)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    )
    match = ipv4.search(url)
    if match:
        ip = match.group(1)
        # Check if it's a private/special IP
        parts = list(map(int, ip.split('.')))
        is_private = (
            parts[0] == 10 or
            (parts[0] == 172 and 16 <= parts[1] <= 31) or
            (parts[0] == 192 and parts[1] == 168) or
            parts[0] == 127
        )
        scope = "private/loopback" if is_private else "public"
        return (True,
                f"Raw {scope} IP address '{ip}' used as domain — "
                "legitimate services always use registered domain names")
    return (False, None)


# ── Main decoder ──────────────────────────────────────────────────────────────

def decode_and_analyse(url: str) -> dict:
    """
    Run all obfuscation checks on a URL.

    Returns
    -------
    dict:
      original_url        : str
      decoded_url         : str  (fully decoded)
      obfuscation_found   : bool
      techniques          : list of detected techniques
      obfuscation_score   : 0-100
      severity_summary    : "clean" | "low" | "medium" | "high" | "critical"
    """
    techniques = []
    score = 0

    sev_scores = {"critical": 35, "high": 20, "medium": 10, "low": 5}

    for name, severity, check_fn in OBFUSCATION_CHECKS:
        try:
            detected, detail = check_fn(url)
            if detected:
                techniques.append({
                    "technique": name,
                    "severity":  severity,
                    "detail":    detail,
                })
                score += sev_scores.get(severity, 5)
        except Exception:
            continue

    # Fully decoded URL
    try:
        decoded_url = urllib.parse.unquote(url)
        decoded_url = urllib.parse.unquote(decoded_url)   # double-decode
    except Exception:
        decoded_url = url

    score = min(100, score)

    if score == 0:
        severity_summary = "clean"
    elif score <= 15:
        severity_summary = "low"
    elif score <= 35:
        severity_summary = "medium"
    elif score <= 60:
        severity_summary = "high"
    else:
        severity_summary = "critical"

    return {
        "original_url":      url,
        "decoded_url":       decoded_url,
        "obfuscation_found": len(techniques) > 0,
        "techniques":        techniques,
        "technique_count":   len(techniques),
        "obfuscation_score": score,
        "severity_summary":  severity_summary,
    }
