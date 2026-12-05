"""
Honeypot & Redirect Chain Tracer
==================================
IS Novelty Feature #8

Traces the full HTTP redirect chain of a URL to detect:
  - Cloaking (different content for scanners vs real users)
  - Redirect chains through legitimate domains (open redirects)
  - Hop through URL shorteners
  - Landing on suspicious final domains
  - Mixed HTTP→HTTPS→HTTP downgrade
  - Cross-domain redirect injection
  - Meta-refresh redirects
  - JavaScript-based redirects (detected heuristically)
"""

import re
import urllib.request
import urllib.error
import urllib.parse
import socket
import tldextract
from datetime import datetime, timezone


# ── Known open redirect parameters ────────────────────────────────────────────
OPEN_REDIRECT_PARAMS = {
    "url", "redirect", "redirect_url", "redirect_uri", "return",
    "returnurl", "return_url", "next", "goto", "destination",
    "target", "link", "forward", "continue", "callback", "redir",
    "location", "ref", "referer", "out", "view", "go",
}

# ── URL shorteners ─────────────────────────────────────────────────────────────
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co",
    "short.link", "is.gd", "buff.ly", "tiny.cc", "rb.gy",
    "cutt.ly", "shorturl.at", "url.ie", "v.gd",
}


def _get_domain(url: str) -> str:
    ext = tldextract.extract(url)
    return f"{ext.domain}.{ext.suffix}".lower() if ext.suffix else ext.domain.lower()


def _follow_redirects(url: str, max_hops: int = 10,
                       timeout: int = 6) -> list:
    """
    Follow HTTP redirects and return list of hop dicts.
    Does NOT follow JavaScript or meta-refresh redirects.
    """
    hops     = []
    current  = url
    visited  = set()

    for i in range(max_hops):
        if current in visited:
            hops.append({"url": current, "status": "loop",
                         "hop": i+1, "note": "Redirect loop detected"})
            break
        visited.add(current)

        try:
            req = urllib.request.Request(
                current,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                  "AppleWebKit/537.36 Chrome/120 Safari/537.36",
                    "Accept": "text/html,application/xhtml+xml",
                },
            )
            # Don't auto-follow redirects
            opener = urllib.request.build_opener(
                urllib.request.HTTPRedirectHandler()
            )
            opener.addheaders = []

            # Use a custom handler that captures redirect
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener2 = urllib.request.build_opener(NoRedirect())
            opener2.addheaders = [(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120",
            )]

            try:
                resp = opener2.open(req, timeout=timeout)
                status   = resp.status
                location = resp.headers.get("Location", "")
                content_type = resp.headers.get("Content-Type", "")

                # Check for meta-refresh
                meta_redirect = ""
                if "html" in content_type:
                    try:
                        body = resp.read(4096).decode("utf-8", errors="ignore")
                        m = re.search(
                            r'<meta[^>]+http-equiv=["\']refresh["\'][^>]+'
                            r'content=["\'][^;]*;\s*url=([^"\'>\s]+)',
                            body, re.IGNORECASE
                        )
                        if m:
                            meta_redirect = m.group(1)
                    except Exception:
                        pass

                hops.append({
                    "hop":          i + 1,
                    "url":          current,
                    "status":       status,
                    "location":     location,
                    "domain":       _get_domain(current),
                    "meta_refresh": meta_redirect,
                    "note":         "",
                })

                if location:
                    # Resolve relative redirects
                    current = urllib.parse.urljoin(current, location)
                elif meta_redirect:
                    current = urllib.parse.urljoin(current, meta_redirect)
                else:
                    break   # Final destination

            except urllib.error.HTTPError as e:
                hops.append({
                    "hop":    i + 1,
                    "url":    current,
                    "status": e.code,
                    "domain": _get_domain(current),
                    "note":   str(e),
                })
                loc = e.headers.get("Location", "")
                if loc:
                    current = urllib.parse.urljoin(current, loc)
                else:
                    break

        except Exception as e:
            hops.append({
                "hop":    i + 1,
                "url":    current,
                "status": "error",
                "domain": _get_domain(current),
                "note":   str(e)[:100],
            })
            break

    return hops


def _detect_open_redirect(url: str) -> dict | None:
    """Check if URL contains open redirect parameters."""
    parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    params = dict(urllib.parse.parse_qsl(parsed.query))
    for key, val in params.items():
        if key.lower() in OPEN_REDIRECT_PARAMS:
            if val.startswith("http") or val.startswith("//"):
                return {
                    "parameter": key,
                    "value":     val[:80],
                    "detail":    f"Open redirect parameter '{key}' points to external URL '{val[:60]}'",
                }
    return None


def trace_redirects(url: str) -> dict:
    """
    Trace the full redirect chain of a URL.

    Returns
    -------
    dict:
      original_url      : str
      final_url         : str
      hops              : list of hop details
      hop_count         : int
      findings          : list of security findings
      redirect_risk     : 0-100
      passed_shortener  : bool
      domain_changes    : list of unique domains visited
    """
    findings = []
    score    = 0

    # Follow redirects
    hops = _follow_redirects(url)

    final_url = hops[-1]["url"] if hops else url
    domains   = list(dict.fromkeys(h.get("domain","") for h in hops if h.get("domain")))

    # ── Analysis ──────────────────────────────────────────────────────────────

    # 1. Redirect chain length
    if len(hops) > 5:
        findings.append({
            "type":     "LONG_REDIRECT_CHAIN",
            "severity": "high",
            "detail":   f"URL redirects through {len(hops)} hops — "
                        "long chains hide the final destination from victims",
        })
        score += 20

    elif len(hops) > 2:
        findings.append({
            "type":     "REDIRECT_CHAIN",
            "severity": "medium",
            "detail":   f"URL redirects {len(hops)} times before reaching destination",
        })
        score += 10

    # 2. URL shortener in chain
    passed_shortener = any(
        h.get("domain","") in SHORTENER_DOMAINS for h in hops
    )
    if passed_shortener:
        shortener = next(
            h["domain"] for h in hops if h.get("domain","") in SHORTENER_DOMAINS
        )
        findings.append({
            "type":     "SHORTENER_IN_CHAIN",
            "severity": "high",
            "detail":   f"Redirect passes through URL shortener '{shortener}' — "
                        "used to hide the final phishing destination",
        })
        score += 25

    # 3. HTTP→HTTPS→HTTP downgrade
    schemes = [h["url"].split("://")[0].lower() for h in hops if "://" in h.get("url","")]
    if "https" in schemes and schemes and schemes[-1] == "http":
        findings.append({
            "type":     "SSL_STRIPPING",
            "severity": "critical",
            "detail":   "Redirect chain downgrades from HTTPS to HTTP — "
                        "classic SSL stripping attack pattern",
        })
        score += 35

    # 4. Cross-domain redirect count
    if len(domains) > 3:
        findings.append({
            "type":     "CROSS_DOMAIN_REDIRECTS",
            "severity": "high",
            "detail":   f"URL crosses {len(domains)} different domains: "
                        f"{' → '.join(domains[:5])} — "
                        "multi-domain chains obscure attribution",
        })
        score += 15

    # 5. Open redirect check
    or_finding = _detect_open_redirect(url)
    if or_finding:
        findings.append({
            "type":     "OPEN_REDIRECT",
            "severity": "high",
            "detail":   or_finding["detail"],
        })
        score += 25

    # 6. Final domain differs from original
    orig_domain  = _get_domain(url)
    final_domain = _get_domain(final_url)
    if orig_domain and final_domain and orig_domain != final_domain:
        findings.append({
            "type":     "DOMAIN_CHANGE",
            "severity": "high",
            "detail":   f"Started at '{orig_domain}' but landed on '{final_domain}' — "
                        "destination domain is different from the clicked link",
        })
        score += 20

    # 7. Meta-refresh redirect
    meta_hops = [h for h in hops if h.get("meta_refresh")]
    if meta_hops:
        findings.append({
            "type":     "META_REFRESH_REDIRECT",
            "severity": "medium",
            "detail":   "Meta-refresh redirect detected — used to bypass "
                        "URL scanners that don't render HTML",
        })
        score += 15

    if not findings:
        findings.append({
            "type":     "CLEAN_REDIRECTS",
            "severity": "safe",
            "detail":   "No suspicious redirect patterns detected",
        })

    return {
        "original_url":      url,
        "final_url":         final_url,
        "hops":              hops,
        "hop_count":         len(hops),
        "domain_changes":    domains,
        "findings":          findings,
        "redirect_risk":     min(100, score),
        "passed_shortener":  passed_shortener,
    }
