"""
PhishGuard AI — Streamlit App
AI-Based Phishing URL Detection with Explainable Security Analysis
9 IS Novelty Modules
"""

import sys
import base64
import json
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
  .block-container{padding-top:1.2rem}
  .stTabs [data-baseweb="tab"]{font-weight:600;font-size:.9rem}
  .verdict-high  {background:#3d1a19;border:1.5px solid #f85149;border-radius:10px;padding:1.2rem}
  .verdict-med   {background:#2d2516;border:1.5px solid #d29922;border-radius:10px;padding:1.2rem}
  .verdict-low   {background:#1a2d1c;border:1.5px solid #3fb950;border-radius:10px;padding:1.2rem}
  .novel-card    {background:#0d1117;border:1px solid rgba(188,140,255,.35);border-radius:8px;padding:1.1rem;margin:.5rem 0}
  .kc-active     {background:rgba(248,81,73,.12);border:1px solid #f85149;border-radius:6px;padding:.5rem .9rem;margin:.3rem 0}
  .kc-inactive   {background:#161b22;border:1px solid #30363d;border-radius:6px;padding:.5rem .9rem;margin:.3rem 0;opacity:.45}
  .ioc-row       {background:#161b22;border-radius:5px;padding:.35rem .8rem;margin:.25rem 0;font-family:monospace;font-size:.82rem}
</style>
""", unsafe_allow_html=True)


# ── Cached loaders ────────────────────────────────────────────────────────────
@st.cache_resource(show_spinner="Loading AI models…")
def load_explainer():
    from explainer import PhishingExplainer
    model_path = ROOT / "models" / "ensemble.pkl"
    if not model_path.exists():
        with st.spinner("Training models for the first time (1-2 min)…"):
            from dataset_generator import generate_dataset
            from train_model import train
            generate_dataset(500, 500, str(ROOT / "data" / "phishing_dataset.csv"))
            train()
    return PhishingExplainer(model_name="ensemble")


@st.cache_data(show_spinner=False)
def load_metrics():
    p = ROOT / "models" / "metrics.json"
    return json.loads(p.read_text()) if p.exists() else {}


# ── Helpers ───────────────────────────────────────────────────────────────────
def verdict_from_prob(prob):
    if prob >= 0.5:  return 1, "PHISHING",   "high"
    if prob >= 0.35: return 0, "SUSPICIOUS", "medium"
    return 0, "LEGITIMATE", "low"


def build_flags(features):
    flags = []
    chk = [
        (features["has_ip_address"],         "high",   "Domain is a raw IP address"),
        (not features["has_https"],           "medium", "URL does not use HTTPS"),
        (features["is_shortener"],            "medium", "Known URL shortener"),
        (features["has_phishing_keyword"],    "high",   f"{features['phishing_keyword_count']} phishing keyword(s)"),
        (features["num_at_symbols"] > 0,      "high",   "@ symbol — credential redirect trick"),
        (features["subdomain_count"] >= 3,    "medium", f"Excessive subdomains ({features['subdomain_count']})"),
        (features["url_length"] > 75,         "low",    f"Long URL ({features['url_length']} chars)"),
        (features["double_slash_redirect"],   "high",   "Double-slash redirect in path"),
        (features["prefix_suffix_hyphen"],    "medium", "Domain starts/ends with hyphen"),
        (features["path_extension_suspicious"],"medium","Suspicious file extension in path"),
        (features["suspicious_tld"],          "low",    "Uncommon TLD"),
        (features["entropy"] > 4.5,           "low",    f"High entropy ({features['entropy']})"),
    ]
    for cond, sev, msg in chk:
        if cond:
            flags.append((sev, msg))
    return flags


SEV_ICON = {"critical":"🔴","high":"🔴","medium":"🟡","low":"⚪","safe":"🟢","clean":"🟢"}
RISK_COLOR = {"high":"#f85149","medium":"#d29922","low":"#3fb950"}


# ══════════════════════════════════════════════════════════════════════════════
#  SIDEBAR
# ══════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown("## 🛡️ PhishGuard AI")
    st.caption("AI-Based Phishing URL Detection\nwith Explainable Security Analysis")
    st.divider()

    scan_mode = st.radio("Scan Mode", [
        "⚡ Quick Scan",
        "🔬 Deep Scan (All 9 modules)",
    ])
    is_deep = "Deep" in scan_mode

    st.divider()
    st.markdown("**Try Examples**")
    examples = {
        "✅ Google":          "https://www.google.com",
        "✅ GitHub":          "https://github.com/trending",
        "✅ PayPal (real)":   "https://www.paypal.com/signin",
        "🚨 PayPal Phish":   "http://paypa1-secure-login.com/verify?user=victim",
        "🚨 Apple Phish":    "http://apple-id-verify.support/unlock?credential=reset",
        "🚨 IP-based":       "http://192.168.1.1/login/account-update.php",
        "🚨 Obfuscated":     "http://xn--pxsl.com/%70%61%79%70%61%6c/login",
        "🚨 BEC Invoice":    "http://invoice-payment-secure.tk/transfer?amount=50000",
    }
    for label, url in examples.items():
        if st.button(label, use_container_width=True):
            st.session_state["url_input"] = url

    st.divider()
    st.markdown("**Model Performance**")
    for key, lbl in [("random_forest","Random Forest"),("xgboost","XGBoost"),
                     ("logistic_regression","LR"),("ensemble","Ensemble ★")]:
        m = load_metrics().get(key, {})
        if m:
            acc = m.get("accuracy", 0) * 100
            st.progress(acc/100, text=f"{lbl}: {acc:.1f}%")

    st.divider()
    st.markdown("**Novel IS Modules**")
    for tag, label in [
        ("🔬","ML + SHAP Explainability"),
        ("🌐","DNS & WHOIS Intelligence"),
        ("🔤","Typosquatting Detection"),
        ("🛰️","Threat Intelligence Feeds"),
        ("🧬","Mutation Analysis"),
        ("🔓","URL Obfuscation Decoder"),
        ("📧","Email Header Analyzer"),
        ("🔒","SSL/TLS Inspector"),
        ("🔗","Redirect Chain Tracer"),
        ("⚔️","Kill-Chain Classifier"),
    ]:
        st.markdown(f"{tag} {label}")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN PAGE
# ══════════════════════════════════════════════════════════════════════════════
st.markdown("# 🛡️ PhishGuard AI")
st.markdown("**AI-Based Phishing URL Detection** · 10 Information Security Modules · SHAP · MITRE ATT&CK · Kill-Chain")

col_i, col_q, col_d, col_r = st.columns([5, 1.2, 1.5, 1.2])
with col_i:
    url_input = st.text_input("", value=st.session_state.get("url_input",""),
                               placeholder="https://example.com/login?redirect=...",
                               label_visibility="collapsed", key="url_input")
with col_q:
    quick_btn = st.button("🔍 Quick", type="primary", use_container_width=True)
with col_d:
    deep_btn  = st.button("⚡ Deep Scan", type="secondary", use_container_width=True)
with col_r:
    pdf_btn   = st.button("📄 PDF", use_container_width=True)

scan_btn = quick_btn or deep_btn
if deep_btn:
    is_deep = True

st.divider()

# ── TABS ──────────────────────────────────────────────────────────────────────
tab_ml, tab_dns, tab_typo, tab_intel, tab_mut, \
tab_obf, tab_email, tab_ssl, tab_redir, tab_kc, tab_hist = st.tabs([
    "🔬 ML Analysis",
    "🌐 DNS Intel",
    "🔤 Typosquat",
    "🛰️ Threat Intel",
    "🧬 Mutations",
    "🔓 Obfuscation",
    "📧 Email Headers",
    "🔒 SSL/TLS",
    "🔗 Redirects",
    "⚔️ Kill-Chain",
    "📜 History",
])


# ══════════════════════════════════════════════════════════════════════════════
#  RUN SCAN
# ══════════════════════════════════════════════════════════════════════════════
if scan_btn and url_input.strip():
    url = url_input.strip()

    with st.spinner("Running ML analysis…"):
        try:
            from feature_extractor import extract_features
            explainer   = load_explainer()
            features    = extract_features(url)
            explanation = explainer.explain(features)
            prob        = explanation["prediction_prob"]
            label, verdict, risk_level = verdict_from_prob(prob)
            flags       = build_flags(features)
            st.session_state.update({
                "last_url": url, "last_features": features,
                "last_explanation": explanation, "last_prob": prob,
                "last_label": label, "last_verdict": verdict,
                "last_risk": risk_level, "last_flags": flags,
            })
        except Exception as e:
            st.error(f"ML analysis failed: {e}")
            st.stop()

    if is_deep:
        import tldextract as _tld
        ext    = _tld.extract(url if "://" in url else "http://"+url)
        domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain

        with st.spinner("DNS & WHOIS…"):
            try:
                from dns_inspector import inspect_domain
                st.session_state["dns_r"] = inspect_domain(domain)
            except Exception as e:
                st.session_state["dns_r"] = {"error": str(e)}

        with st.spinner("Typosquatting…"):
            try:
                from typosquat_detector import analyse_typosquatting
                st.session_state["typo_r"] = analyse_typosquatting(url)
            except Exception as e:
                st.session_state["typo_r"] = {"error": str(e)}

        with st.spinner("Threat intelligence…"):
            try:
                from threat_intel import check_threat_intel
                st.session_state["intel_r"] = check_threat_intel(url)
            except Exception as e:
                st.session_state["intel_r"] = {"error": str(e)}

        with st.spinner("Mutation analysis…"):
            try:
                from mutation_analyzer import analyse_mutations
                st.session_state["mut_r"] = analyse_mutations(url)
            except Exception as e:
                st.session_state["mut_r"] = {"error": str(e)}

        with st.spinner("Obfuscation decoder…"):
            try:
                from obfuscation_decoder import decode_and_analyse
                st.session_state["obf_r"] = decode_and_analyse(url)
            except Exception as e:
                st.session_state["obf_r"] = {"error": str(e)}

        with st.spinner("SSL/TLS inspection…"):
            try:
                from ssl_tls_inspector import inspect_ssl
                st.session_state["ssl_r"] = inspect_ssl(url)
            except Exception as e:
                st.session_state["ssl_r"] = {"error": str(e)}

        with st.spinner("Redirect tracing…"):
            try:
                from redirect_tracer import trace_redirects
                st.session_state["redir_r"] = trace_redirects(url)
            except Exception as e:
                st.session_state["redir_r"] = {"error": str(e)}

        with st.spinner("Kill-chain classification…"):
            try:
                from killchain_classifier import classify_killchain
                st.session_state["kc_r"] = classify_killchain(
                    url, features=features, ml_verdict=verdict
                )
            except Exception as e:
                st.session_state["kc_r"] = {"error": str(e)}

    # History
    if "scan_history" not in st.session_state:
        st.session_state["scan_history"] = []
    st.session_state["scan_history"].insert(0, {
        "URL":     url[:70]+"…" if len(url)>70 else url,
        "Verdict": verdict,
        "Risk%":   round(prob*100,1),
        "Mode":    "Deep" if is_deep else "Quick",
    })
    st.session_state["scan_history"] = st.session_state["scan_history"][:30]
    st.success(f"✅ Scan complete — **{verdict}** ({round(prob*100,1)}%)")

# ── PDF download ──────────────────────────────────────────────────────────────
if pdf_btn and "last_prob" in st.session_state:
    with st.spinner("Generating PDF…"):
        try:
            from report_generator import generate_pdf_report
            path = generate_pdf_report(
                url=st.session_state["last_url"],
                label=st.session_state["last_label"],
                prob=st.session_state["last_prob"],
                features=st.session_state["last_features"],
                shap_explanation=st.session_state["last_explanation"],
                chart_b64=st.session_state["last_explanation"].get("chart_b64"),
            )
            with open(path,"rb") as f:
                st.download_button("⬇️ Download PDF", f.read(),
                                   "phishing_report.pdf","application/pdf",
                                   use_container_width=True)
        except Exception as e:
            st.error(f"PDF error: {e}")
elif pdf_btn:
    st.warning("Scan a URL first.")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 1 — ML ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════
with tab_ml:
    if "last_prob" not in st.session_state:
        st.info("Enter a URL above and click Quick or Deep Scan.")
    else:
        prob      = st.session_state["last_prob"]
        verdict   = st.session_state["last_verdict"]
        risk      = st.session_state["last_risk"]
        features  = st.session_state["last_features"]
        expl      = st.session_state["last_explanation"]
        flags     = st.session_state["last_flags"]
        color     = RISK_COLOR[risk]
        cls       = {"high":"verdict-high","medium":"verdict-med","low":"verdict-low"}[risk]
        icon      = {"high":"🚨","medium":"⚠️","low":"✅"}[risk]

        st.markdown(f"""
        <div class="{cls}">
          <h2 style="margin:0;color:{color}">{icon} {verdict}</h2>
          <p style="margin:.4rem 0 0;font-family:monospace;font-size:.82rem;color:#8b949e;word-break:break-all">{st.session_state['last_url']}</p>
          <p style="margin:.5rem 0 0">Phishing Probability: <strong style="color:{color};font-size:1.2rem">{prob*100:.1f}%</strong></p>
        </div>""", unsafe_allow_html=True)

        st.markdown("")
        c1,c2,c3,c4 = st.columns(4)
        m = load_metrics()
        c1.metric("Ensemble Accuracy", f"{m.get('ensemble',{}).get('accuracy',0)*100:.1f}%")
        c2.metric("AUC-ROC",           f"{m.get('ensemble',{}).get('auc_roc',0)*100:.1f}%")
        c3.metric("F1 Score",          f"{m.get('ensemble',{}).get('f1_score',0)*100:.1f}%")
        c4.metric("CV Accuracy",       f"{m.get('ensemble',{}).get('cv_mean',0)*100:.1f}%")

        st.markdown("### ⚠️ Security Flags")
        if not flags:
            st.success("No flags detected.")
        else:
            for sev, msg in flags:
                st.markdown(f"{SEV_ICON.get(sev,'⚪')} **{sev.upper()}** — {msg}")

        st.markdown("### 🔍 SHAP Feature Contributions")
        if expl.get("chart_b64"):
            st.image(base64.b64decode(expl["chart_b64"]), use_column_width=True)

        st.markdown("### 📊 Top Contributing Features")
        import pandas as pd
        top = expl.get("top_contributors",[])
        if top:
            st.dataframe(pd.DataFrame([{
                "Feature":    t["feature"],
                "Value":      t["feature_value"],
                "SHAP":       round(t["shap_value"],5),
                "Direction":  "→ Phishing" if t["shap_value"]>0 else "→ Legit",
            } for t in top]), use_container_width=True, hide_index=True)

        with st.expander("🗂️ All 30 Extracted Features"):
            sm = {s["feature"]:s["shap_value"] for s in expl.get("shap_values",[])}
            st.dataframe(pd.DataFrame([{
                "Feature":k,"Value":v,"SHAP":round(sm.get(k,0),5)
            } for k,v in features.items()]),
            use_container_width=True, hide_index=True)


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 2 — DNS INTELLIGENCE
# ══════════════════════════════════════════════════════════════════════════════
with tab_dns:
    st.markdown('<div class="novel-card"><strong>🌐 NOVEL MODULE #1 — DNS & WHOIS Intelligence</strong><br/><small>Live domain registration, DNS records, SSL cert age, reverse DNS analysis</small></div>', unsafe_allow_html=True)
    if "dns_r" not in st.session_state:
        st.info("Run a Deep Scan to see DNS intelligence.")
    else:
        dns = st.session_state["dns_r"]
        if "error" in dns:
            st.error(f"DNS error: {dns['error']}")
        else:
            reg = dns.get("registration_info",{})
            di  = dns.get("dns_info",{})
            ssl = dns.get("ssl_info",{})

            c1,c2,c3,c4,c5,c6 = st.columns(6)
            age = reg.get("domain_age_days")
            c1.metric("Domain Age",   f"{age}d" if age else "?")
            c2.metric("Registered",   reg.get("registered_date","?"))
            c3.metric("Registrar",    (reg.get("registrar","?") or "?")[:18])
            c4.metric("MX Record",    "✅" if di.get("has_mx_record") else "❌ Missing")
            c5.metric("SSL",          "✅ Valid" if ssl.get("valid") else "❌ Invalid")
            c6.metric("DNS Risk",     f"{dns.get('dns_risk_score',0)}/100")

            st.markdown("**Findings:**")
            for ind in dns.get("risk_indicators",[]):
                st.markdown(f"{SEV_ICON.get(ind['severity'],'⚪')} **{ind['severity'].upper()}** [{ind['type']}] — {ind['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 3 — TYPOSQUATTING
# ══════════════════════════════════════════════════════════════════════════════
with tab_typo:
    st.markdown('<div class="novel-card"><strong>🔤 NOVEL MODULE #2 — Typosquatting & Brand Impersonation</strong><br/><small>Levenshtein + bigram + homoglyph + combosquatting vs 20 brands</small></div>', unsafe_allow_html=True)
    if "typo_r" not in st.session_state:
        st.info("Run a Deep Scan.")
    else:
        t = st.session_state["typo_r"]
        if t.get("typosquat_risk") == "none":
            st.success("✅ No brand impersonation detected.")
        else:
            c1,c2 = st.columns([2,1])
            c1.markdown(f"**Impersonated brand:** `{t.get('impersonated_brand','?')}`")
            score = t.get("similarity_score",0)
            c2.metric("Similarity", f"{score}%")
            st.progress(score/100)
            attacks = t.get("attack_types",[])
            if attacks:
                st.markdown("**Attack types:** " + " · ".join(f"`{a}`" for a in attacks))
            for f in t.get("findings",[]):
                st.markdown(f"🔴 **{f['attack']}** — {f['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 4 — THREAT INTEL
# ══════════════════════════════════════════════════════════════════════════════
with tab_intel:
    st.markdown('<div class="novel-card"><strong>🛰️ NOVEL MODULE #3 — Threat Intelligence Feeds</strong><br/><small>OpenPhish live feed · Signature patterns · TLD reputation</small></div>', unsafe_allow_html=True)
    if "intel_r" not in st.session_state:
        st.info("Run a Deep Scan.")
    else:
        intel = st.session_state["intel_r"]
        ts = intel.get("threat_score",0)
        c1,c2,c3 = st.columns(3)
        c1.metric("Threat Score", f"{ts}/100")
        c2.metric("Feed Matches", len(intel.get("feed_matches",[])))
        c3.metric("Pattern Hits", len(intel.get("pattern_matches",[])))

        feeds = intel.get("feed_matches",[])
        if feeds:
            for f in feeds:
                st.error(f"🔴 Listed in **{f}** threat feed")
        else:
            st.success("✅ Not listed in any live threat feeds")

        for f in intel.get("intel_findings",[]):
            icon = SEV_ICON.get(f.get("severity","low"),"⚪")
            st.markdown(f"{icon} **{f.get('source',f.get('severity',''))}** — {f['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 5 — MUTATIONS
# ══════════════════════════════════════════════════════════════════════════════
with tab_mut:
    st.markdown('<div class="novel-card"><strong>🧬 NOVEL MODULE #4 — Behavioral Mutation Analysis</strong><br/><small>9 attack variant types scored by ML — quantifies domain attack surface</small></div>', unsafe_allow_html=True)
    if "mut_r" not in st.session_state:
        st.info("Run a Deep Scan.")
    else:
        mut = st.session_state["mut_r"]
        c1,c2,c3 = st.columns(3)
        c1.metric("Total Mutations",    mut.get("total_mutations",0))
        c2.metric("High-Risk Variants", mut.get("attack_surface",0))
        c3.metric("Max Score",          f"{mut.get('max_mutation_score',0)}%")
        st.info(mut.get("summary",""))
        import pandas as pd
        muts = mut.get("mutations",[])
        if muts:
            st.dataframe(pd.DataFrame([{
                "Mutated URL":  m["url"],
                "Attack Type":  m["category"],
                "Risk Score %": m["risk_score"],
                "Level":        m["risk_level"].upper(),
            } for m in muts]), use_container_width=True, hide_index=True)


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 6 — OBFUSCATION
# ══════════════════════════════════════════════════════════════════════════════
with tab_obf:
    st.markdown('<div class="novel-card"><strong>🔓 NOVEL MODULE #5 — URL Obfuscation Decoder</strong><br/><small>Percent-encoding · Hex/Octal/Integer IP · Punycode · Base64 · Null byte · JavaScript scheme</small></div>', unsafe_allow_html=True)
    if "obf_r" not in st.session_state:
        st.info("Run a Deep Scan, or enter a URL and scan now.")
        # Allow standalone obfuscation analysis
        obf_url = st.text_input("Test URL for obfuscation", key="obf_url_standalone",
                                 placeholder="http://xn--pxsl.com/%70%61%79/%00/login")
        if st.button("Decode", key="obf_decode_btn"):
            from obfuscation_decoder import decode_and_analyse
            st.session_state["obf_r"] = decode_and_analyse(obf_url)
            st.rerun()
    else:
        obf = st.session_state["obf_r"]
        c1,c2,c3 = st.columns(3)
        c1.metric("Obfuscation Score", f"{obf.get('obfuscation_score',0)}/100")
        c2.metric("Techniques Found",  obf.get("technique_count",0))
        c3.metric("Severity",          obf.get("severity_summary","clean").upper())

        if obf.get("decoded_url") != obf.get("original_url"):
            st.markdown("**Decoded URL:**")
            st.code(obf.get("decoded_url",""), language=None)

        if not obf.get("obfuscation_found"):
            st.success("✅ No obfuscation techniques detected.")
        else:
            for t in obf.get("techniques",[]):
                icon = SEV_ICON.get(t["severity"],"⚪")
                st.markdown(f"{icon} **{t['severity'].upper()}** — **{t['technique']}**")
                st.caption(f"  → {t['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 7 — EMAIL HEADERS
# ══════════════════════════════════════════════════════════════════════════════
with tab_email:
    st.markdown('<div class="novel-card"><strong>📧 NOVEL MODULE #6 — Phishing Email Header Analyzer</strong><br/><small>SPF · DKIM · DMARC · Reply-To mismatch · Display name spoofing · X-Mailer fingerprinting</small></div>', unsafe_allow_html=True)

    from email_header_analyzer import SAMPLE_PHISHING_HEADERS, SAMPLE_LEGIT_HEADERS
    col1, col2 = st.columns([3,1])
    with col2:
        if st.button("Load Phishing Sample", use_container_width=True):
            st.session_state["email_input"] = SAMPLE_PHISHING_HEADERS
        if st.button("Load Legit Sample", use_container_width=True):
            st.session_state["email_input"] = SAMPLE_LEGIT_HEADERS

    with col1:
        headers_input = st.text_area(
            "Paste raw email headers here",
            value=st.session_state.get("email_input",""),
            height=180,
            key="email_input",
            placeholder="From: ...\nTo: ...\nSubject: ...\nReceived: ...",
        )

    if st.button("🔍 Analyse Headers", type="primary", key="analyze_headers"):
        if headers_input.strip():
            from email_header_analyzer import analyze_email_headers
            result = analyze_email_headers(headers_input)

            c1,c2,c3,c4 = st.columns(4)
            rs = result["email_risk_score"]
            color = "#f85149" if rs>=60 else "#d29922" if rs>=25 else "#3fb950"
            c1.metric("Risk Score", f"{rs}/100")
            c2.metric("Verdict",    result["verdict"].upper())
            auth = result["auth_results"]
            c3.metric("SPF",  auth.get("spf","?").upper())
            c4.metric("DKIM", auth.get("dkim","?").upper())

            st.markdown("**Authentication Results:**")
            for proto in ["spf","dkim","dmarc"]:
                val = auth.get(proto,"none")
                icon = "🟢" if val == "pass" else "🔴"
                st.markdown(f"{icon} **{proto.upper()}** = `{val}`")

            st.markdown("**Header Summary:**")
            hs = result["header_summary"]
            import pandas as pd
            st.dataframe(pd.DataFrame([
                {"Field":k.replace("_"," ").title(),"Value":str(v)[:80]}
                for k,v in hs.items() if v
            ]), use_container_width=True, hide_index=True)

            st.markdown("**Findings:**")
            for f in result["findings"]:
                icon = SEV_ICON.get(f["severity"],"⚪")
                st.markdown(f"{icon} **{f['severity'].upper()}** [{f['type']}] — {f['detail']}")
        else:
            st.warning("Paste some email headers first.")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 8 — SSL/TLS
# ══════════════════════════════════════════════════════════════════════════════
with tab_ssl:
    st.markdown('<div class="novel-card"><strong>🔒 NOVEL MODULE #7 — SSL/TLS Deep Inspector</strong><br/><small>Protocol version · Cipher suite · Certificate validity · HSTS · CA tier · DV vs EV</small></div>', unsafe_allow_html=True)
    if "ssl_r" not in st.session_state:
        st.info("Run a Deep Scan, or test a domain directly.")
        ssl_host = st.text_input("Test hostname (e.g. paypal.com)", key="ssl_host_input")
        if st.button("Inspect SSL", key="ssl_inspect_btn"):
            from ssl_tls_inspector import inspect_ssl
            with st.spinner("Connecting…"):
                st.session_state["ssl_r"] = inspect_ssl("https://"+ssl_host)
            st.rerun()
    else:
        ssl = st.session_state["ssl_r"]
        ci  = ssl.get("certificate_info",{})
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Grade",          ssl.get("grade","?"))
        c2.metric("SSL Risk Score", f"{ssl.get('ssl_risk_score',0)}/100")
        c3.metric("Protocol",       ci.get("protocol","?"))
        c4.metric("HSTS",           "✅" if ci.get("hsts_enabled") else "❌")

        if ci:
            st.markdown("**Certificate Details:**")
            import pandas as pd
            st.dataframe(pd.DataFrame([
                {"Field":k.replace("_"," ").title(),"Value":str(v)[:60]}
                for k,v in ci.items()
            ]), use_container_width=True, hide_index=True)

        st.markdown("**Findings:**")
        for f in ssl.get("findings",[]):
            icon = SEV_ICON.get(f["severity"],"⚪")
            st.markdown(f"{icon} **{f['severity'].upper()}** [{f['type']}] — {f['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 9 — REDIRECT TRACER
# ══════════════════════════════════════════════════════════════════════════════
with tab_redir:
    st.markdown('<div class="novel-card"><strong>🔗 NOVEL MODULE #8 — Redirect Chain Tracer</strong><br/><small>Follows all HTTP hops · Open redirect detection · SSL stripping · Meta-refresh · Shortener chains</small></div>', unsafe_allow_html=True)
    if "redir_r" not in st.session_state:
        st.info("Run a Deep Scan.")
    else:
        redir = st.session_state["redir_r"]
        c1,c2,c3 = st.columns(3)
        c1.metric("Hops",           redir.get("hop_count",0))
        c2.metric("Redirect Risk",  f"{redir.get('redirect_risk',0)}/100")
        c3.metric("Shortener",      "⚠️ Yes" if redir.get("passed_shortener") else "✅ No")

        hops = redir.get("hops",[])
        if hops:
            st.markdown("**Redirect Chain:**")
            import pandas as pd
            st.dataframe(pd.DataFrame([{
                "Hop":    h.get("hop"),
                "Status": h.get("status",""),
                "Domain": h.get("domain",""),
                "URL":    h.get("url","")[:70],
            } for h in hops]), use_container_width=True, hide_index=True)

        domains = redir.get("domain_changes",[])
        if len(domains) > 1:
            st.markdown("**Domain path:** " + " → ".join(f"`{d}`" for d in domains))

        st.markdown("**Findings:**")
        for f in redir.get("findings",[]):
            icon = SEV_ICON.get(f["severity"],"⚪")
            st.markdown(f"{icon} **{f['severity'].upper()}** [{f['type']}] — {f['detail']}")


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 10 — KILL CHAIN
# ══════════════════════════════════════════════════════════════════════════════
with tab_kc:
    st.markdown('<div class="novel-card"><strong>⚔️ NOVEL MODULE #9 — Attack Kill-Chain Classifier</strong><br/><small>Lockheed Martin Cyber Kill Chain · MITRE ATT&CK techniques · IOCs · Delivery vector</small></div>', unsafe_allow_html=True)
    if "kc_r" not in st.session_state:
        st.info("Run a Deep Scan.")
    else:
        kc = st.session_state["kc_r"]
        c1,c2 = st.columns(2)
        c1.metric("Attack Type",     kc.get("attack_type","?"))
        c2.metric("Delivery Vector", kc.get("delivery_vector","?"))

        st.markdown("### 🔗 Cyber Kill-Chain Stages")
        for stage in kc.get("kill_chain_stages",[]):
            if stage["active"]:
                st.markdown(
                    f'<div class="kc-active">🔴 <strong>Stage {stage["stage"]}: {stage["name"]}</strong> — {stage["description"]}</div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    f'<div class="kc-inactive">⬜ Stage {stage["stage"]}: {stage["name"]}</div>',
                    unsafe_allow_html=True,
                )

        st.markdown("### 🎯 MITRE ATT&CK Techniques")
        for t in kc.get("mitre_techniques",[]):
            st.markdown(f"**[{t['id']}]({t['url']}) {t['name']}** — {t['description']}")

        st.markdown("### 🔎 Indicators of Compromise (IOCs)")
        for ioc in kc.get("iocs",[]):
            st.markdown(
                f'<div class="ioc-row"><strong>{ioc["type"]}</strong>: {ioc["value"]} <span style="color:#6e7681">— {ioc["note"]}</span></div>',
                unsafe_allow_html=True,
            )


# ══════════════════════════════════════════════════════════════════════════════
#  TAB 11 — HISTORY
# ══════════════════════════════════════════════════════════════════════════════
with tab_hist:
    st.markdown("### 📜 Session Scan History")
    history = st.session_state.get("scan_history",[])
    if not history:
        st.info("No scans yet.")
    else:
        import pandas as pd
        st.dataframe(pd.DataFrame(history), use_container_width=True, hide_index=True)
        col1,col2 = st.columns([1,5])
        with col1:
            if st.button("🗑️ Clear"):
                st.session_state["scan_history"] = []
                st.rerun()

        # Risk distribution
        counts = {"PHISHING":0,"SUSPICIOUS":0,"LEGITIMATE":0}
        for h in history:
            v = h.get("Verdict","")
            if v in counts:
                counts[v] += 1
        total = len(history) or 1
        st.markdown("**Risk Distribution:**")
        c1,c2,c3 = st.columns(3)
        c1.metric("🔴 Phishing",    f"{counts['PHISHING']}/{len(history)}")
        c2.metric("🟡 Suspicious",  f"{counts['SUSPICIOUS']}/{len(history)}")
        c3.metric("🟢 Legitimate",  f"{counts['LEGITIMATE']}/{len(history)}")


# ── Footer ────────────────────────────────────────────────────────────────────
st.divider()
st.markdown(
    "<p style='text-align:center;color:#6e7681;font-size:.78rem'>"
    "PhishGuard AI · 10 Information Security Modules · "
    "ML Ensemble · SHAP · DNS/WHOIS · Threat Intel · Typosquatting · "
    "Obfuscation Decoder · Email Headers · SSL/TLS · Redirect Tracer · "
    "Kill-Chain · MITRE ATT&CK"
    "</p>",
    unsafe_allow_html=True,
)
