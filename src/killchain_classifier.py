"""
Attack Kill-Chain Classifier
==============================
IS Novelty Feature #9

Maps a phishing URL to its stage in the attack kill-chain using
two frameworks:

  1. Lockheed Martin Cyber Kill Chain (7 stages)
  2. MITRE ATT&CK for Enterprise — relevant phishing techniques

Also classifies the PHISHING ATTACK TYPE:
  - Credential Harvesting
  - Malware Delivery
  - Business Email Compromise (BEC) setup
  - Spear Phishing lure
  - Vishing/Smishing redirect
  - Fake login portal
  - Drive-by Download
  - Watering Hole
"""

import re
import tldextract
import urllib.parse


# ── Kill Chain Stage definitions ──────────────────────────────────────────────
KILL_CHAIN_STAGES = {
    1: ("Reconnaissance",    "Attacker gathers target information"),
    2: ("Weaponization",     "Attacker creates the phishing payload/lure"),
    3: ("Delivery",          "Phishing URL delivered via email/SMS/social media"),
    4: ("Exploitation",      "Victim clicks URL, vulnerability/trust exploited"),
    5: ("Installation",      "Malware dropped or credential form loaded"),
    6: ("C2 (Command & Control)", "Stolen credentials sent to attacker server"),
    7: ("Actions on Objectives", "Account takeover, data exfiltration, fraud"),
}

# ── MITRE ATT&CK techniques ───────────────────────────────────────────────────
MITRE_TECHNIQUES = {
    "T1566.001": ("Phishing: Spearphishing Attachment",
                  "Email with malicious attachment"),
    "T1566.002": ("Phishing: Spearphishing Link",
                  "Email with malicious URL"),
    "T1566.003": ("Phishing: Spearphishing via Service",
                  "Phishing through social media / messaging"),
    "T1189":     ("Drive-by Compromise",
                  "Victim visits site that exploits browser vulnerability"),
    "T1056.003": ("Input Capture: Web Portal Capture",
                  "Fake login page captures credentials"),
    "T1078":     ("Valid Accounts",
                  "Use of harvested credentials for access"),
    "T1204.001": ("User Execution: Malicious Link",
                  "User clicks link that initiates attack"),
    "T1598.003": ("Phishing for Information: Spearphishing Link",
                  "Link used to harvest information"),
    "T1114":     ("Email Collection",
                  "Attacker accesses victim's email after compromise"),
    "T1486":     ("Data Encrypted for Impact",
                  "Ransomware deployment post-compromise"),
}

# ── Attack type patterns ──────────────────────────────────────────────────────
ATTACK_TYPE_PATTERNS = [
    ("Credential Harvesting",
     [r"login", r"signin", r"sign-in", r"account", r"password",
      r"verify", r"confirm", r"credential", r"auth"],
     ["T1056.003", "T1566.002", "T1598.003"],
     [4, 5, 6]),

    ("Malware Delivery",
     [r"\.exe$", r"\.zip$", r"\.rar$", r"\.bat$", r"\.cmd$",
      r"\.scr$", r"download", r"install", r"setup", r"update\.php"],
     ["T1566.001", "T1204.001", "T1189"],
     [3, 4, 5]),

    ("Fake Login Portal",
     [r"paypal", r"apple", r"microsoft", r"amazon", r"google",
      r"facebook", r"netflix", r"bank", r"ebay"],
     ["T1056.003", "T1566.002"],
     [3, 4, 5, 6]),

    ("Drive-by Download",
     [r"exploit", r"iframe", r"flash", r"java", r"plugin",
      r"browser-update", r"adobe-update"],
     ["T1189", "T1204.001"],
     [4, 5]),

    ("Business Email Compromise",
     [r"invoice", r"payment", r"transfer", r"wire", r"receipt",
      r"purchase.*order", r"remittance"],
     ["T1566.002", "T1078"],
     [3, 4, 7]),

    ("Account Takeover Setup",
     [r"reset", r"recover", r"unlock", r"suspend", r"blocked",
      r"expire", r"reactivate"],
     ["T1566.002", "T1078", "T1056.003"],
     [3, 4, 5, 6, 7]),

    ("Survey / Prize Scam",
     [r"prize", r"winner", r"free", r"gift", r"reward",
      r"congratulations", r"claim", r"won"],
     ["T1566.002", "T1598.003"],
     [3, 4]),

    ("Tech Support Scam",
     [r"virus", r"infected", r"alert", r"warning", r"support",
      r"microsoft.*support", r"apple.*support", r"call.*now"],
     ["T1566.002", "T1204.001"],
     [3, 4]),
]

# ── Delivery vector patterns ──────────────────────────────────────────────────
DELIVERY_INDICATORS = {
    "Email (Spearphishing)": [
        r"unsubscribe", r"email.*link", r"click.*here",
        r"view.*browser", r"utm_medium=email",
    ],
    "SMS (Smishing)": [
        r"sms", r"text", r"mobile", r"phone", r"track.*package",
        r"delivery.*notification",
    ],
    "Social Media": [
        r"facebook", r"instagram", r"twitter", r"linkedin",
        r"social", r"share",
    ],
    "Search Engine Poisoning": [
        r"utm_source=google", r"utm_source=bing", r"adwords",
    ],
}


def classify_killchain(url: str, features: dict = None,
                        ml_verdict: str = "UNKNOWN") -> dict:
    """
    Classify a URL's attack type and kill-chain stage.

    Parameters
    ----------
    url         : The URL to classify
    features    : Optional feature dict from feature_extractor
    ml_verdict  : ML model verdict ("PHISHING"/"LEGITIMATE"/"SUSPICIOUS")

    Returns
    -------
    dict:
      attack_type        : str
      kill_chain_stages  : list of active stages
      mitre_techniques   : list of applicable ATT&CK techniques
      delivery_vector    : str
      iocs               : list of Indicators of Compromise
      severity           : str
      classification     : dict
    """
    url_lower = url.lower()

    # ── 1. Identify attack type ───────────────────────────────────────────────
    matched_type   = "Unknown / Generic Phishing"
    matched_stages = [3, 4]           # Delivery + Exploitation always apply
    matched_mitre  = ["T1566.002", "T1204.001"]
    best_score     = 0

    for atype, patterns, mitre, stages in ATTACK_TYPE_PATTERNS:
        hits = sum(1 for p in patterns if re.search(p, url_lower))
        if hits > best_score:
            best_score     = hits
            matched_type   = atype
            matched_stages = list(set([3] + stages))
            matched_mitre  = mitre

    # ── 2. Delivery vector ────────────────────────────────────────────────────
    delivery = "Email (Spearphishing)"   # most common default
    for vector, patterns in DELIVERY_INDICATORS.items():
        if any(re.search(p, url_lower) for p in patterns):
            delivery = vector
            break

    # ── 3. Build IOCs ─────────────────────────────────────────────────────────
    iocs = []
    ext  = tldextract.extract(url if "://" in url else "http://" + url)

    iocs.append({
        "type":  "URL",
        "value": url[:100],
        "note":  "Full phishing URL",
    })

    if ext.domain and ext.suffix:
        iocs.append({
            "type":  "Domain",
            "value": f"{ext.domain}.{ext.suffix}",
            "note":  "Phishing domain",
        })

    if ext.subdomain:
        iocs.append({
            "type":  "Subdomain",
            "value": f"{ext.subdomain}.{ext.domain}.{ext.suffix}",
            "note":  "Full subdomain used in attack",
        })

    # Extract IPs
    ip_matches = re.findall(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', url)
    for ip in ip_matches:
        iocs.append({"type": "IP Address", "value": ip, "note": "IP in URL"})

    # Extract query params
    try:
        parsed = urllib.parse.urlparse(url if "://" in url else "http://"+url)
        params = dict(urllib.parse.parse_qsl(parsed.query))
        for key, val in list(params.items())[:5]:
            iocs.append({
                "type":  "Query Parameter",
                "value": f"{key}={val[:40]}",
                "note":  "URL parameter (possible tracking/redirect)",
            })
    except Exception:
        pass

    # ── 4. Kill chain stage details ───────────────────────────────────────────
    stage_details = []
    for stage_num in sorted(set(matched_stages)):
        name, desc = KILL_CHAIN_STAGES.get(stage_num, ("Unknown", ""))
        stage_details.append({
            "stage":       stage_num,
            "name":        name,
            "description": desc,
            "active":      True,
        })

    # Always show all 7 stages, mark active ones
    all_stages = []
    for num, (name, desc) in KILL_CHAIN_STAGES.items():
        all_stages.append({
            "stage":       num,
            "name":        name,
            "description": desc,
            "active":      num in matched_stages,
        })

    # ── 5. MITRE technique details ────────────────────────────────────────────
    mitre_details = []
    for tid in matched_mitre:
        if tid in MITRE_TECHNIQUES:
            name, desc = MITRE_TECHNIQUES[tid]
            mitre_details.append({
                "id":          tid,
                "name":        name,
                "description": desc,
                "url":         f"https://attack.mitre.org/techniques/{tid.replace('.','/')}",
            })

    # ── 6. Severity ───────────────────────────────────────────────────────────
    if ml_verdict == "PHISHING":
        severity = "critical"
    elif ml_verdict == "SUSPICIOUS":
        severity = "high"
    else:
        severity = "low"

    return {
        "attack_type":       matched_type,
        "kill_chain_stages": all_stages,
        "active_stages":     sorted(matched_stages),
        "mitre_techniques":  mitre_details,
        "delivery_vector":   delivery,
        "iocs":              iocs,
        "severity":          severity,
        "ml_verdict":        ml_verdict,
        "classification": {
            "framework":        "Lockheed Martin Cyber Kill Chain + MITRE ATT&CK",
            "attack_category":  matched_type,
            "delivery_method":  delivery,
            "primary_technique": matched_mitre[0] if matched_mitre else "T1566",
        },
    }
