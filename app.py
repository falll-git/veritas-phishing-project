import streamlit as st
import joblib
import re
import math
import socket
import time
from urllib.parse import urlparse
from datetime import datetime

import dns.resolver
import whois
import tldextract
import pandas as pd

st.set_page_config(
    page_title="Veritas.ID — Deteksi Phishing",
    page_icon="🛡️",
    layout="centered"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;700&family=Space+Mono:wght@400;700&display=swap');

html, body, [class*="css"], .stApp {
    font-family: 'Space Grotesk', sans-serif !important;
    background-color: #fdfaf3 !important;
    color: #111111 !important;
}

.block-container {
    padding-top: 2.5rem !important;
    padding-bottom: 2.5rem !important;
    max-width: 680px !important;
}

div[data-testid="stDecoration"] { display: none !important; }
hr { border-top: 1.5px solid #e3ddc8 !important; margin: 1.5rem 0 !important; }

.nb-topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding-bottom: 18px;
    margin-bottom: 22px;
    border-bottom: 3px solid #111;
}

.nb-badge {
    background: #f5c842;
    border: 2px solid #111;
    border-radius: 6px;
    padding: 4px 10px;
    font-family: 'Space Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    box-shadow: 2px 2px 0 #111;
    display: inline-block;
    color: #111 !important;
}

.nb-live {
    display: flex;
    align-items: center;
    gap: 6px;
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    font-weight: 700;
    color: #111 !important;
}

.nb-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #39d97e;
    border: 1.5px solid #111;
    display: inline-block;
}

.nb-header {
    padding-bottom: 22px;
    margin-bottom: 24px;
    border-bottom: 3px solid #111;
}

.nb-title {
    font-size: 44px;
    font-weight: 700;
    letter-spacing: -1px;
    line-height: 1;
    color: #111 !important;
}

.nb-title-dot {
    background: #f5c842;
    border: 3px solid #111;
    border-radius: 50%;
    width: 14px;
    height: 14px;
    display: inline-block;
    margin: 0 3px;
}

.nb-sub {
    font-size: 14px;
    font-weight: 500;
    color: #555 !important;
    margin-top: 10px;
}

.nb-fieldlabel {
    display: inline-block;
    background: #232466;
    color: #fff !important;
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.5px;
    text-transform: uppercase;
    padding: 5px 12px;
    border: 2px solid #111;
    border-radius: 6px;
    box-shadow: 3px 3px 0 #111;
    margin-bottom: 14px;
}

div[data-testid="stTextInput"] input {
    background: #ffffff !important;
    border: 3px solid #111 !important;
    border-radius: 10px !important;
    color: #111 !important;
    font-family: 'Space Grotesk', sans-serif !important;
    font-size: 15px !important;
    font-weight: 500 !important;
    box-shadow: none !important;
    padding: 12px 14px !important;
}

div[data-testid="stTextInput"] input:focus {
    box-shadow: 5px 5px 0 #111 !important;
}

div[data-testid="stTextInput"] label {
    display: none !important;
}

.nb-hint {
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    font-weight: 500;
    color: #999 !important;
    margin: 6px 0 16px;
}

.stButton > button {
    background: #232466 !important;
    color: #fff !important;
    border: 3px solid #111 !important;
    border-radius: 10px !important;
    font-family: 'Space Grotesk', sans-serif !important;
    font-size: 14px !important;
    font-weight: 700 !important;
    padding: 11px 26px !important;
    box-shadow: 4px 4px 0 #111 !important;
    transition: transform 0.1s, box-shadow 0.1s !important;
}

.stButton > button p {
    color: #fff !important;
}

.stButton > button:hover {
    transform: translate(-1px, -1px);
    box-shadow: 5px 5px 0 #111 !important;
    background: #2e2f80 !important;
    border: 3px solid #111 !important;
}

.stButton > button:active {
    transform: translate(2px, 2px);
    box-shadow: 1px 1px 0 #111 !important;
}

.nb-verdict {
    border: 3px solid #111;
    border-radius: 12px;
    box-shadow: 6px 6px 0 #111;
    margin: 24px 0 20px;
    overflow: hidden;
}

.nb-verdict-top {
    padding: 6px 16px;
    font-family: 'Space Mono', monospace;
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    background: #f87171;
    border-bottom: 3px solid #111;
    color: #111 !important;
}

.nb-verdict-top.ok {
    background: #7ee2a8;
}

.nb-verdict-main {
    background: #ffffff;
    padding: 22px 18px;
    font-size: 32px;
    font-weight: 700;
    letter-spacing: -0.5px;
    color: #111 !important;
}

.nb-confbox {
    border: 3px solid #111;
    border-radius: 12px;
    box-shadow: 6px 6px 0 #111;
    padding: 16px 18px;
    margin: 0 0 20px;
    background: #ffffff;
}

.nb-conftop {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
}

.nb-conflabel {
    font-family: 'Space Mono', monospace;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    color: #111 !important;
}

.nb-confpct {
    font-size: 20px;
    font-weight: 700;
    color: #111 !important;
}

div[data-testid="stProgress"] > div {
    background: #eee !important;
    border: 2px solid #111 !important;
    border-radius: 7px !important;
    height: 14px !important;
}

div[data-testid="stProgress"] > div > div {
    border-radius: 5px !important;
}

.nb-stats {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
}

.nb-stat {
    background: #ffffff;
    border: 2.5px solid #111;
    border-radius: 10px;
    padding: 11px 14px;
    box-shadow: 3px 3px 0 #111;
}

.nb-statk {
    font-family: 'Space Mono', monospace;
    font-size: 9px;
    font-weight: 700;
    text-transform: uppercase;
    color: #999 !important;
    margin-bottom: 3px;
}

.nb-statv {
    font-size: 14px;
    font-weight: 700;
    color: #111 !important;
}

.nb-detailbox {
    border: 2.5px solid #111;
    border-radius: 10px;
    padding: 14px 16px;
    margin-top: 16px;
    background: #ffffff;
}

.nb-detailrow {
    display: flex;
    justify-content: space-between;
    padding: 5px 0;
    font-family: 'Space Mono', monospace;
    font-size: 12px;
    border-bottom: 1px solid #eee;
}

.nb-detailrow:last-child { border-bottom: none; }

footer { display: none !important; }
#MainMenu { display: none !important; }
header { display: none !important; }
</style>
""", unsafe_allow_html=True)


# ── Load model, scaler, daftar fitur ────────────────────────
@st.cache_resource
def load_artifacts():
    model = joblib.load("best_model.pkl")
    scaler = joblib.load("scaler.pkl")
    feature_columns = joblib.load("feature_columns.pkl")
    return model, scaler, feature_columns

model, scaler, feature_columns = load_artifacts()


# ── Fungsi bantu ─────────────────────────────────────────────
def extract_entropy(s):
    if not s:
        return 0.0
    prob = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


def extract_features_from_url(url):
    features = {}

    parsed = urlparse(url if '://' in url else 'http://' + url)
    hostname = parsed.hostname or ''
    path = parsed.path or ''
    query = parsed.query or ''
    ext = tldextract.extract(url)
    domain = ext.domain
    tld = ext.suffix
    full_domain = f"{domain}.{tld}" if tld else domain

    # ── Lexical features ──
    features['url_length'] = len(url)
    features['domain_length'] = len(full_domain)
    features['hostname_length'] = len(hostname)
    features['path_length'] = len(path)
    path_segs = [p for p in path.split('/') if p]
    features['first_dir_length'] = len(path_segs[0]) if path_segs else 0
    features['tld_length'] = len(tld)
    features['tld_length_domain'] = len(tld)
    features['url_depth'] = len(path_segs)
    features['query_length'] = len(query)
    features['path_segments_count'] = len(path_segs)
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_letters'] = sum(c.isalpha() for c in url)
    features['num_special_chars'] = sum(not c.isalnum() for c in url)
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_at'] = url.count('@')
    features['num_percent'] = url.count('%')
    features['num_equals'] = url.count('=')
    features['num_question'] = url.count('?')
    features['num_ampersand'] = url.count('&')
    features['num_hash'] = url.count('#')
    features['num_underscore'] = url.count('_')
    features['num_special'] = features['num_special_chars']
    features['num_slash'] = url.count('/')
    features['num_params'] = len(query.split('&')) if query else 0
    features['entropy_url'] = extract_entropy(url)
    features['entropy_hostname'] = extract_entropy(hostname)
    features['entropy_domain'] = extract_entropy(domain)
    features['entropy_path'] = extract_entropy(path)
    features['query_entropy'] = extract_entropy(query)
    total_chars = len(url) if len(url) > 0 else 1
    features['ratio_digits'] = features['num_digits'] / total_chars
    features['ratio_letters'] = features['num_letters'] / total_chars
    features['ratio_special_chars'] = features['num_special_chars'] / total_chars
    features['uppercase_ratio'] = sum(c.isupper() for c in url) / total_chars
    features['lowercase_ratio'] = sum(c.islower() for c in url) / total_chars
    features['is_ip_address'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+$', hostname) else 0
    features['starts_with_ip'] = features['is_ip_address']
    suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club', 'work']
    features['is_suspicious_tld'] = 1 if tld in suspicious_tlds else 0
    features['uses_https'] = 1 if parsed.scheme == 'https' else 0
    features['has_www'] = 1 if hostname.startswith('www.') else 0
    features['unusual_double_slash'] = 1 if '//' in path else 0
    features['multiple_http'] = 1 if url.lower().count('http') > 1 else 0
    features['contains_port_number'] = 1 if parsed.port else 0
    features['path_has_encoded_chars'] = 1 if '%' in path else 0
    features['query_has_base64'] = 1 if re.search(r'[A-Za-z0-9+/]{20,}={0,2}', query) else 0
    features['contains_login'] = 1 if 'login' in url.lower() else 0
    features['contains_secure'] = 1 if 'secure' in url.lower() else 0
    features['contains_verify'] = 1 if 'verify' in url.lower() else 0
    features['contains_account'] = 1 if 'account' in url.lower() else 0
    features['contains_update'] = 1 if 'update' in url.lower() else 0
    features['contains_bank'] = 1 if 'bank' in url.lower() else 0
    features['contains_cloud'] = 1 if 'cloud' in url.lower() else 0
    brands = ['google', 'facebook', 'paypal', 'amazon', 'apple', 'microsoft']
    features['contains_brand'] = 1 if any(b in url.lower() for b in brands) else 0
    query_params = query.split('&') if query else []
    features['query_key_count'] = len(query_params)
    vals = [p.split('=')[1] for p in query_params if '=' in p]
    features['query_value_length_avg'] = sum(len(v) for v in vals) / len(vals) if vals else 0

    # ── DNS features (live lookup, pakai resolver publik 8.8.8.8 / 1.1.1.1) ──
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ['8.8.8.8', '1.1.1.1']
    resolver.timeout = 4
    resolver.lifetime = 4

    features['success'] = 1
    try:
        socket.gethostbyname(hostname)
        features['dns_resolves'] = 1
    except Exception:
        features['dns_resolves'] = 0

    try:
        resolver.resolve(full_domain, 'MX')
        features['has_mx_record'] = 1
    except Exception:
        features['has_mx_record'] = 0

    try:
        resolver.resolve(full_domain, 'TXT')
        features['has_txt_record'] = 1
    except Exception:
        features['has_txt_record'] = 0

    try:
        resolver.resolve(full_domain, 'NS')
        features['has_ns_record'] = 1
    except Exception:
        features['has_ns_record'] = 0

    try:
        answer = resolver.resolve(hostname, 'A')
        features['ttl_value'] = answer.rrset.ttl
        features['ip_count'] = len(answer)
    except Exception:
        features['ttl_value'] = 0
        features['ip_count'] = 0

    try:
        cname = resolver.resolve(hostname, 'CNAME')
        features['cname_count'] = len(cname)
    except Exception:
        features['cname_count'] = 0

    try:
        ip = socket.gethostbyname(hostname)
        features['resolves_to_private_ip'] = 1 if ip.startswith(('10.', '192.168.', '172.')) else 0
    except Exception:
        features['resolves_to_private_ip'] = 0

    # ── WHOIS features (live lookup, dengan retry) ──
    whois_result = None
    for attempt in range(2):
        try:
            whois_result = whois.whois(full_domain)
            if whois_result and whois_result.domain_name:
                break
        except Exception:
            whois_result = None
            continue

    if whois_result and whois_result.domain_name:
        try:
            features['whois_success'] = 1
            creation = whois_result.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                if creation.tzinfo is not None:
                    creation = creation.replace(tzinfo=None)
                age_days = (datetime.now() - creation).days
                features['domain_age_days'] = age_days
                features['creation_year'] = creation.year
                features['domain_is_recent'] = 1 if age_days < 365 else 0
                features['domain_registered_before_2020'] = 1 if creation.year < 2020 else 0
            else:
                features['domain_age_days'] = 0
                features['creation_year'] = 0
                features['domain_is_recent'] = 1
                features['domain_registered_before_2020'] = 0

            expiration = whois_result.expiration_date
            if isinstance(expiration, list):
                expiration = expiration[0]
            if expiration:
                if expiration.tzinfo is not None:
                    expiration = expiration.replace(tzinfo=None)
                features['expiration_days'] = (expiration - datetime.now()).days
            else:
                features['expiration_days'] = 0

            features['registrar_valid'] = 1 if whois_result.registrar else 0
            name_servers = whois_result.name_servers or []
            if isinstance(name_servers, str):
                name_servers = [name_servers]
            features['name_servers_count'] = len(name_servers)
            features['is_privacy_protected'] = 1 if whois_result.registrar and 'privacy' in str(whois_result.registrar).lower() else 0
            features['whois_missing'] = 0
        except Exception:
            features['whois_success'] = 0
            features['domain_age_days'] = 0
            features['creation_year'] = 0
            features['domain_is_recent'] = 1
            features['domain_registered_before_2020'] = 0
            features['expiration_days'] = 0
            features['registrar_valid'] = 0
            features['name_servers_count'] = 0
            features['is_privacy_protected'] = 0
            features['whois_missing'] = 1
    else:
        features['whois_success'] = 0
        features['domain_age_days'] = 0
        features['creation_year'] = 0
        features['domain_is_recent'] = 1
        features['domain_registered_before_2020'] = 0
        features['expiration_days'] = 0
        features['registrar_valid'] = 0
        features['name_servers_count'] = 0
        features['is_privacy_protected'] = 0
        features['whois_missing'] = 1

    return features


# ── Top bar ──────────────────────────────────────────────────
st.markdown("""
<div class="nb-topbar">
    <div class="nb-badge">SISTEM DETEKSI PHISHING</div>
    <div class="nb-live"><div class="nb-dot"></div><span>AKTIF</span></div>
</div>
""", unsafe_allow_html=True)

# ── Header ───────────────────────────────────────────────────
st.markdown("""
<div class="nb-header">
    <div class="nb-title">Veritas<span class="nb-title-dot"></span>ID</div>
    <div class="nb-sub">Deteksi website phishing berbasis machine learning &amp; analisis real-time DNS/WHOIS</div>
</div>
""", unsafe_allow_html=True)

# ── Input ────────────────────────────────────────────────────
st.markdown('<div class="nb-fieldlabel">URL Website</div>', unsafe_allow_html=True)

url_input = st.text_input(
    label="url website",
    placeholder="contoh: https://www.example.com",
    label_visibility="collapsed"
)

st.markdown(
    '<div class="nb-hint">Sistem akan mengecek struktur URL, DNS, dan data registrasi domain secara real-time (3–8 detik).</div>',
    unsafe_allow_html=True
)

analyze = st.button("Analisis →", use_container_width=True)

st.markdown("---")


# ── Hasil ────────────────────────────────────────────────────
if analyze:
    if not url_input.strip():
        st.error("Masukkan URL terlebih dahulu.")
    else:
        with st.spinner("Mengecek struktur URL, DNS, dan WHOIS secara real-time..."):
            start = time.time()
            try:
                feat_dict = extract_features_from_url(url_input.strip())
                feat_df = pd.DataFrame([feat_dict])[feature_columns]
                feat_scaled = scaler.transform(feat_df)

                pred = model.predict(feat_scaled)[0]
                proba = model.predict_proba(feat_scaled)[0]
                conf = proba[int(pred)]
                elapsed = round(time.time() - start, 2)
                error_occurred = False
            except Exception as e:
                error_occurred = True
                error_msg = str(e)

        if error_occurred:
            st.error(f"Gagal menganalisis URL. Pastikan format URL benar. Detail: {error_msg}")
        else:
            is_phishing = int(pred) == 1
            pct = round(conf * 100, 1)
            label = "Terindikasi Phishing" if is_phishing else "Situs Tampak Aman"
            top_txt = "PERINGATAN" if is_phishing else "AMAN"
            cls = "" if is_phishing else "ok"
            bar_val = conf

            st.markdown(f"""
            <div class="nb-verdict">
                <div class="nb-verdict-top {cls}">{top_txt}</div>
                <div class="nb-verdict-main">{label}</div>
            </div>
            """, unsafe_allow_html=True)

            st.markdown(f"""
            <div class="nb-confbox">
                <div class="nb-conftop">
                    <span class="nb-conflabel">Keyakinan model</span>
                    <span class="nb-confpct">{pct}%</span>
                </div>
            """, unsafe_allow_html=True)
            st.progress(bar_val)
            st.markdown('</div>', unsafe_allow_html=True)

            st.markdown(f"""
            <div class="nb-stats">
                <div class="nb-stat"><div class="nb-statk">Model</div><div class="nb-statv">Random Forest</div></div>
                <div class="nb-stat"><div class="nb-statk">Waktu analisis</div><div class="nb-statv">{elapsed}s</div></div>
                <div class="nb-stat"><div class="nb-statk">Pakai HTTPS</div><div class="nb-statv">{"Ya" if feat_dict['uses_https'] else "Tidak"}</div></div>
                <div class="nb-stat"><div class="nb-statk">Umur domain</div><div class="nb-statv">{feat_dict['domain_age_days']} hari</div></div>
            </div>
            """, unsafe_allow_html=True)

            with st.expander("Lihat detail teknis"):
                st.markdown(f"""
                <div class="nb-detailbox">
                    <div class="nb-detailrow"><span>DNS resolve</span><span>{"Ya" if feat_dict['dns_resolves'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Punya MX record</span><span>{"Ya" if feat_dict['has_mx_record'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Punya TXT record</span><span>{"Ya" if feat_dict['has_txt_record'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Punya NS record</span><span>{"Ya" if feat_dict['has_ns_record'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>WHOIS ditemukan</span><span>{"Ya" if feat_dict['whois_success'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Tahun registrasi domain</span><span>{feat_dict['creation_year'] if feat_dict['creation_year'] else "Tidak diketahui"}</span></div>
                    <div class="nb-detailrow"><span>TLD mencurigakan</span><span>{"Ya" if feat_dict['is_suspicious_tld'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Pakai alamat IP langsung</span><span>{"Ya" if feat_dict['is_ip_address'] else "Tidak"}</span></div>
                    <div class="nb-detailrow"><span>Mengandung kata mencurigakan</span><span>{"Ya" if (feat_dict['contains_login'] or feat_dict['contains_verify'] or feat_dict['contains_account']) else "Tidak"}</span></div>
                </div>
                """, unsafe_allow_html=True)
