#!/usr/bin/env python3
"""LinkGuard – Smart URL Safety Scanner

Console-first demo scanner with improved normalization, safer parsing, and a richer
set of lightweight heuristic checks.

Notes:
- This is NOT a definitive phishing detector.
- It avoids network calls to remain fast/offline-friendly.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

# Optional web UI (only needed if you run with --web)
try:
    from flask import Flask, jsonify, render_template_string, request
except Exception:
    Flask = None  # type: ignore
    jsonify = None  # type: ignore
    render_template_string = None  # type: ignore
    request = None  # type: ignore
# ========= UI ========= #

CYBER_UI_HTML = r"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>LinkGuard — Cyber URL Scanner</title>
  <style>
    :root{
      --bg:#070a12; --panel:#0b1020cc; --panel2:#0b1020;
      --fg:#e6f1ff; --muted:#8aa4c5; --grid:#0f1b33;
      --neon:#22f7c9; --neon2:#7c4dff; --warn:#ffd166; --bad:#ff4d6d; --ok:#00f5a0;
      --shadow: 0 12px 40px rgba(0,0,0,.55);
    }
    *{box-sizing:border-box}
    body{
      margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
      color:var(--fg);
      background:
        radial-gradient(900px 500px at 20% -10%, rgba(34,247,201,.22), transparent 60%),
        radial-gradient(800px 420px at 80% 10%, rgba(124,77,255,.20), transparent 60%),
        linear-gradient(180deg, #060913 0%, #040611 60%, #03040b 100%);
      min-height:100vh;
      overflow-x:hidden;
    }
    /* animated grid */
    .grid{
      position:fixed; inset:0; pointer-events:none; opacity:.55; mix-blend-mode:screen;
      background:
        linear-gradient(var(--grid) 1px, transparent 1px),
        linear-gradient(90deg, var(--grid) 1px, transparent 1px);
      background-size: 48px 48px;
      transform: perspective(900px) rotateX(60deg) translateY(-160px);
      filter: blur(.2px);
      animation: drift 14s linear infinite;
    }
    @keyframes drift{0%{background-position:0 0}100%{background-position:0 360px}}

    .wrap{max-width:1100px; margin:0 auto; padding:32px 18px 70px; position:relative}

    .top{
      display:flex; gap:16px; align-items:center; justify-content:space-between; flex-wrap:wrap;
      margin-bottom:18px;
    }

    .brand{
      display:flex; align-items:center; gap:12px;
    }
    .logo{
      width:44px; height:44px; border-radius:12px;
      background: radial-gradient(circle at 30% 30%, rgba(34,247,201,.85), rgba(124,77,255,.65));
      box-shadow: 0 0 0 1px rgba(255,255,255,.08), 0 20px 40px rgba(0,0,0,.45);
      position:relative;
      overflow:hidden;
    }
    .logo:before{
      content:""; position:absolute; inset:-40px;
      background: conic-gradient(from 90deg, rgba(34,247,201,.0), rgba(34,247,201,.45), rgba(124,77,255,.35), rgba(34,247,201,.0));
      animation: spin 3.5s linear infinite;
    }
    @keyframes spin{to{transform:rotate(360deg)}}

    h1{margin:0; font-size:20px; letter-spacing:.8px}
    .tag{color:var(--muted); font-size:13px; margin-top:2px}

    .pill{
      padding:8px 10px; border-radius:999px; background:rgba(255,255,255,.05);
      border:1px solid rgba(255,255,255,.08);
      color:var(--muted); font-size:12px;
    }

    .panel{
      background:linear-gradient(180deg, rgba(11,16,32,.78), rgba(11,16,32,.48));
      border:1px solid rgba(255,255,255,.10);
      border-radius:18px;
      box-shadow: var(--shadow);
      overflow:hidden;
    }

    .scanbar{
      display:flex; gap:10px; padding:16px; align-items:center; flex-wrap:wrap;
      border-bottom:1px solid rgba(255,255,255,.08);
    }

    .input{
      flex:1; min-width:240px;
      background:rgba(0,0,0,.35);
      border:1px solid rgba(255,255,255,.10);
      color:var(--fg);
      padding:14px 14px;
      border-radius:14px;
      outline:none;
      box-shadow: inset 0 0 0 1px rgba(255,255,255,.03);
    }
    .input:focus{border-color:rgba(34,247,201,.55); box-shadow:0 0 0 3px rgba(34,247,201,.12)}

    .btn{
      padding:12px 14px; border-radius:14px; cursor:pointer;
      border:1px solid rgba(255,255,255,.12);
      background:
        radial-gradient(120px 50px at 20% 20%, rgba(34,247,201,.35), transparent 60%),
        radial-gradient(120px 50px at 80% 0%, rgba(124,77,255,.30), transparent 60%),
        rgba(255,255,255,.05);
      color:var(--fg);
      font-weight:600;
      letter-spacing:.3px;
      transition: transform .08s ease, border-color .2s ease;
      position:relative;
      overflow:hidden;
    }
    .btn:active{transform: translateY(1px)}
    .btn:hover{border-color:rgba(34,247,201,.45)}

    .btn.secondary{
      background:rgba(255,255,255,.04);
      color:var(--muted);
    }

    .row{display:grid; grid-template-columns: 1.2fr .8fr; gap:16px; padding:16px}
    @media (max-width:900px){.row{grid-template-columns:1fr}}

    .card{
      border-radius:16px;
      background:rgba(0,0,0,.28);
      border:1px solid rgba(255,255,255,.08);
      padding:14px;
    }

    .label{color:var(--muted); font-size:12px; letter-spacing:.4px; text-transform:uppercase}
    .value{margin-top:6px; font-size:14px; line-height:1.5}

    .meter{
      height:10px; border-radius:999px; background:rgba(255,255,255,.08);
      overflow:hidden; margin-top:10px;
      border:1px solid rgba(255,255,255,.08);
    }
    .bar{height:100%; width:0%; border-radius:999px; transition: width .35s ease}

    .badge{
      display:inline-flex; gap:8px; align-items:center;
      padding:8px 10px; border-radius:999px;
      border:1px solid rgba(255,255,255,.10);
      background:rgba(255,255,255,.05);
      font-weight:700; letter-spacing:.4px;
    }
    .dot{width:8px; height:8px; border-radius:99px; background:var(--muted)}

    .list{margin:10px 0 0; padding-left:18px; color:var(--fg)}
    .list li{margin:6px 0; color:rgba(230,241,255,.92)}

    .muted{color:var(--muted)}

    .footer{
      margin-top:14px; display:flex; justify-content:space-between; gap:10px; flex-wrap:wrap;
      color:var(--muted); font-size:12px;
      padding:0 4px;
    }

    .glow{
      position:absolute; inset:-2px;
      background: linear-gradient(90deg, rgba(34,247,201,.0), rgba(34,247,201,.25), rgba(124,77,255,.25), rgba(34,247,201,.0));
      filter: blur(18px);
      opacity:.45;
      pointer-events:none;
      animation: pulse 3.5s ease-in-out infinite;
    }
    @keyframes pulse{0%,100%{opacity:.25}50%{opacity:.6}}

    .kbd{font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; padding:2px 6px; border-radius:8px;
      border:1px solid rgba(255,255,255,.12); background:rgba(0,0,0,.25); color:rgba(230,241,255,.92)}

    .mono{font-family: ui-monospace, SFMono-Regular, Menlo, monospace}

    .toast{
      position:fixed; right:16px; bottom:16px; max-width:360px;
      background:rgba(11,16,32,.92);
      border:1px solid rgba(255,255,255,.12);
      border-radius:14px;
      padding:12px 12px;
      box-shadow: var(--shadow);
      color:var(--fg);
      transform: translateY(14px);
      opacity:0;
      transition: all .25s ease;
      z-index:50;
    }
    .toast.show{transform:translateY(0); opacity:1}
  </style>
</head>
<body>
  <div class="grid"></div>
  <div class="wrap">
    <div class="top">
      <div class="brand">
        <div class="logo" aria-hidden="true"></div>
        <div>
          <h1>LinkGuard <span class="muted">— Cyber URL Safety Scanner</span></h1>
          <div class="tag">Offline heuristics • Verdict + confidence • Cybersecurity UI</div>
        </div>
      </div>
      <div class="pill mono">Tip: Press <span class="kbd">Enter</span> to scan • Add <span class="kbd">https://</span> when possible</div>
    </div>

    <div class="panel" id="panel">
      <div class="glow"></div>
      <div class="scanbar">
        <input class="input mono" id="url" placeholder="Paste a URL… e.g., https://absher.sa" autocomplete="off" />
        <button class="btn" id="scan">Scan</button>
        <button class="btn secondary" id="demo">Load Demo URLs</button>
      </div>

      <div class="row">
        <div class="card">
          <div class="label">Verdict</div>
          <div class="value">
            <span class="badge" id="verdictBadge"><span class="dot" id="verdictDot"></span><span id="verdict">—</span></span>
            <span class="muted" style="margin-left:10px">Confidence: <span id="conf">—</span>%</span>
          </div>
          <div class="meter" aria-label="risk meter"><div class="bar" id="bar"></div></div>
          <div class="value muted" style="margin-top:10px">Risk Score: <span class="mono" id="score">—</span> / 100 • <span id="label">—</span></div>
          <div class="value" style="margin-top:10px"><span class="label">Recommendation</span><div class="value" id="reco">—</div></div>
        </div>

        <div class="card">
          <div class="label">Normalized</div>
          <div class="value mono" id="norm">—</div>
          <div class="label" style="margin-top:12px">Hostname</div>
          <div class="value mono" id="host">—</div>
          <div class="label" style="margin-top:12px">Export</div>
          <div class="value muted">For batch export use CLI: <span class="kbd">--csv results.csv</span> or <span class="kbd">--json</span></div>
        </div>
      </div>

      <div class="row" style="padding-top:0">
        <div class="card">
          <div class="label">Reasons</div>
          <ul class="list" id="reasons"><li class="muted">No scan yet.</li></ul>
        </div>
        <div class="card">
          <div class="label">Score Breakdown</div>
          <ul class="list" id="breakdown"><li class="muted">Enable by scanning a URL.</li></ul>
        </div>
      </div>
    </div>

    <div class="footer">
      <div>Local web UI running on <span class="mono">127.0.0.1</span>. No URLs are sent anywhere.</div>
      <div class="mono">/api/scan</div>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    const $ = (id) => document.getElementById(id);

    function toast(msg){
      const t = $('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(()=>t.classList.remove('show'), 2200);
    }

    function setVerdictUI(verdict, score){
      const dot = $('verdictDot');
      const bar = $('bar');
      $('verdict').textContent = verdict;
      $('score').textContent = score;

      // bar width
      bar.style.width = Math.max(0, Math.min(100, score)) + '%';

      // colors
      if(verdict === 'PHISHING'){
        dot.style.background = getComputedStyle(document.documentElement).getPropertyValue('--bad');
        bar.style.background = getComputedStyle(document.documentElement).getPropertyValue('--bad');
      } else if(verdict === 'SUSPICIOUS'){
        dot.style.background = getComputedStyle(document.documentElement).getPropertyValue('--warn');
        bar.style.background = getComputedStyle(document.documentElement).getPropertyValue('--warn');
      } else if(verdict === 'SAFE'){
        dot.style.background = getComputedStyle(document.documentElement).getPropertyValue('--ok');
        bar.style.background = getComputedStyle(document.documentElement).getPropertyValue('--ok');
      } else {
        dot.style.background = '#94a3b8';
        bar.style.background = '#94a3b8';
      }
    }

    function fillList(el, items){
      el.innerHTML = '';
      if(!items || items.length === 0){
        const li = document.createElement('li');
        li.className = 'muted';
        li.textContent = 'None.';
        el.appendChild(li);
        return;
      }
      items.forEach(x=>{
        const li = document.createElement('li');
        li.textContent = x;
        el.appendChild(li);
      });
    }

    async function scan(){
      const url = $('url').value.trim();
      if(!url){ toast('Paste a URL first'); return; }

      $('scan').disabled = true;
      $('scan').textContent = 'Scanning…';

      try{
        const res = await fetch('/api/scan', {
          method:'POST',
          headers:{'Content-Type':'application/json'},
          body: JSON.stringify({url})
        });
        const data = await res.json();

        if(!data.valid){
          setVerdictUI('INVALID', 100);
          $('conf').textContent = data.confidence ?? 100;
          $('label').textContent = data.label ?? 'Invalid URL';
          $('reco').textContent = data.recommendation ?? 'Do not open.';
          $('norm').textContent = data.normalized_url || '—';
          $('host').textContent = data.hostname || '—';
          fillList($('reasons'), data.reasons || ['Invalid URL']);
          fillList($('breakdown'), []);
          toast('Invalid URL');
          return;
        }

        setVerdictUI(data.verdict, data.score);
        $('conf').textContent = data.confidence;
        $('label').textContent = data.label;
        $('reco').textContent = data.recommendation;
        $('norm').textContent = data.normalized_url;
        $('host').textContent = data.hostname;

        fillList($('reasons'), data.reasons);

        // breakdown
        const parts = Object.entries(data.features || {})
          .sort((a,b)=>b[1]-a[1])
          .map(([k,v])=>`${k}: +${v}`);
        fillList($('breakdown'), parts);

        toast('Scan complete');
      }catch(e){
        toast('Scan failed (is the server running?)');
      }finally{
        $('scan').disabled = false;
        $('scan').textContent = 'Scan';
      }
    }

    $('scan').addEventListener('click', scan);
    $('url').addEventListener('keydown', (e)=>{ if(e.key==='Enter'){ scan(); } });

    $('demo').addEventListener('click', ()=>{
      const samples = [
        'https://absher.sa',
        'http://absher-sa-login.top/verify',
        'https://bit.ly/3xyz',
        'http://192.168.1.10/login?redirect=https%3a%2f%2fabsher.sa',
      ];
      $('url').value = samples[Math.floor(Math.random()*samples.length)];
      toast('Loaded a demo URL');
    });
  </script>
</body>
</html>
"""
def run_web(scanner: 'LinkGuardScanner', host: str, port: int, debug: bool) -> int:
    if Flask is None:
        print("Flask is not installed. Install it with: pip install flask")
        return 2

    app = Flask(__name__)

    @app.get("/")
    def index():
        return render_template_string(CYBER_UI_HTML)

    @app.post("/api/scan")
    def api_scan():
        payload = request.get_json(silent=True) or {}
        url = (payload.get("url") or "").strip()
        result = scanner.analyze(url)
        return jsonify(asdict(result))

    print(f"\nLinkGuard Web UI running at http://{host}:{port}")
    print("Press CTRL+C to stop.\n")
    app.run(host=host, port=port, debug=debug)
    return 0


# ========= Config ========= #

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "free", "gift", "win", "reset",
    "confirm", "payment", "wallet", "support",
    "helpdesk", "password", "otp",
]

# Focus on national / government services impersonation (Saudi context)
GOV_KEYWORDS = [
    "absher", "moi", "my.gov.sa", "gov.sa",
    "ksalogin", "ksa-login", "sa-login", "absher-ksa",
    "nafath", "iam",
]

# Known trusted official domains (no penalties)
TRUSTED_DOMAINS = {
    "absher.sa",
    "www.absher.sa",
    "my.gov.sa",
    "www.my.gov.sa",
    "moi.gov.sa",
    "www.moi.gov.sa",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "country", "quest", "rest", "gq", "tk",
}

SUSPICIOUS_FILE_EXTS = {
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".jar", ".apk",
}

COMMON_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "rebrand.ly",
}

# Common redirect/URL-carrying parameter names (often used to bounce users)
REDIRECT_PARAM_KEYS = {
    "redirect", "redirect_uri", "redirect_url", "return", "returnto", "next",
    "url", "dest", "destination", "continue", "callback", "target",
}

# Scoring weights (tweakable)
WEIGHTS: Dict[str, int] = {
    "no_https": 18,
    "ip_domain": 25,
    "port_present": 8,
    "non_standard_port": 10,
    "credentials_in_url": 30,
    "at_symbol": 12,
    "many_subdomains": 10,
    "hyphens": 8,
    "digits_heavy": 10,
    "long_domain": 8,
    "very_long_url": 10,
    "long_path": 8,
    "long_query": 8,
    "suspicious_keywords": 18,
    "gov_impersonation": 30,
    "punycode_idn": 18,
    "non_ascii_host": 18,
    "suspicious_tld": 10,
    "shortener": 18,
    "download_ext": 20,
    "redirect_param": 14,
    "trusted_brand_in_host": 18,
    "trusted_brand_in_path": 10,
    "nested_scheme": 12,
    "double_slash_path": 8,
    "encoded_url": 12,
}

HIGH_RISK_THRESHOLD = 65
MEDIUM_RISK_THRESHOLD = 35

# Strict IPv4 and loose IPv6 markers
IPV4_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# ANSI colors (works in most terminals)
COLOR_RED = "\033[91m"
COLOR_YELLOW = "\033[93m"
COLOR_GREEN = "\033[92m"
COLOR_RESET = "\033[0m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"


# ========= Data ========= #

@dataclass
class ScanResult:
    url: str
    normalized_url: str
    hostname: str
    score: int
    label: str
    verdict: str
    recommendation: str
    confidence: int
    reasons: List[str]
    features: Dict[str, int]
    valid: bool
    color: str


# ========= Scanner ========= #

class LinkGuardScanner:
    """Heuristic-based URL scanner for fast offline analysis."""

    def __init__(self) -> None:
        self.suspicious_keywords = [k.lower() for k in SUSPICIOUS_KEYWORDS]
        self.gov_keywords = [k.lower() for k in GOV_KEYWORDS]
        self.trusted_domains = {d.lower() for d in TRUSTED_DOMAINS}
        self.trusted_suffixes = {d.lower().lstrip("www.") for d in TRUSTED_DOMAINS}
        self.shorteners = {d.lower() for d in COMMON_SHORTENERS}

    def analyze(self, url: str) -> ScanResult:
        url_original = url
        url = (url or "").strip()

        if not url:
            return self._invalid_result(url_original, "Empty URL provided.")

        normalized = self._normalize_url(url)
        parsed = self._safe_parse(normalized)
        if parsed is None or not parsed.hostname:
            return self._invalid_result(url_original, "Invalid URL format.")

        hostname = (parsed.hostname or "").lower().strip(".")

        # Trusted shortcut (exact trusted host OR real subdomain of trusted suffix)
        if self._is_trusted_host(hostname):
            return ScanResult(
                url=url_original,
                normalized_url=normalized,
                hostname=hostname,
                score=0,
                label="Low Risk (Likely Safe)",
                verdict="SAFE",
                recommendation="Safe to open. Still avoid entering passwords unless you expected it.",
                confidence=95,
                reasons=["Official trusted domain detected."],
                features={},
                valid=True,
                color=COLOR_GREEN,
            )

        score = 0
        reasons: List[str] = []
        features: Dict[str, int] = {}

        def add(feature: str, reason: str) -> None:
            nonlocal score
            w = WEIGHTS.get(feature, 0)
            if w <= 0:
                return
            score += w
            features[feature] = features.get(feature, 0) + w
            reasons.append(reason)

        full = normalized.lower()
        path = parsed.path or ""
        query = parsed.query or ""

        host_lc = hostname.lower()
        path_lc = path.lower()
        query_lc = query.lower()

        # 1) HTTPS
        if parsed.scheme != "https":
            add("no_https", "URL is not using HTTPS (secure connection).")

        # 2) Credentials (user:pass@host)
        if parsed.username or parsed.password:
            add("credentials_in_url", "URL contains embedded credentials (user:pass@host).")

        # 3) '@' symbol
        if "@" in full:
            add("at_symbol", "URL contains '@' which may hide the real destination.")

        # 4) IP literal
        if self._is_ip_host(hostname):
            add("ip_domain", "URL uses an IP address instead of a domain name.")

        # 5) Ports
        if parsed.port is not None:
            add("port_present", f"URL specifies a port ({parsed.port}).")
            if parsed.port not in (80, 443):
                add("non_standard_port", "URL uses a non-standard port.")

        # 6) Subdomains
        if hostname.count(".") >= 3:
            add("many_subdomains", "Domain contains many subdomains (possible obfuscation).")

        # 7) Hyphens
        if "-" in hostname:
            add("hyphens", "Domain contains hyphens, often used in look-alike sites.")

        # 8) Digits-heavy hostname
        if self._digit_ratio(hostname) >= 0.30:
            add("digits_heavy", "Domain contains many digits (often seen in generated/fake domains).")

        # 9) Length checks
        if len(hostname) > 30:
            add("long_domain", "Domain name is unusually long.")
        if len(full) > 120:
            add("very_long_url", "URL is unusually long.")
        if len(path) > 60:
            add("long_path", "URL path is unusually long.")
        if len(query) > 80:
            add("long_query", "URL query string is unusually long.")

        # 10) Punycode / IDN risk (homograph-related)
        if hostname.startswith("xn--") or ".xn--" in hostname:
            add("punycode_idn", "Domain uses Punycode (IDN) which can be abused for look-alike attacks.")

        # 11) Non-ASCII hostname
        if any(ord(ch) > 127 for ch in host_lc):
            add("non_ascii_host", "Hostname contains non-ASCII characters (possible look-alike/homograph risk).")

        # 12) Suspicious TLD
        tld = self._tld(hostname)
        if tld and tld in SUSPICIOUS_TLDS:
            add("suspicious_tld", f"Top-level domain '.{tld}' is frequently abused.")

        # 13) Shortener
        if hostname in self.shorteners:
            add("shortener", "URL is a known link shortener (destination is hidden).")

        # 14) Suspicious keywords
        if self._contains_any(full, self.suspicious_keywords):
            add("suspicious_keywords", "URL contains suspicious keywords (e.g., login, verify, bank).")

        # 15) Government / impersonation keywords
        if self._contains_any(full, self.gov_keywords):
            add("gov_impersonation", "URL appears to impersonate a government service (e.g., Absher).")

        # 16) Dangerous download extension
        if self._ends_with_any(path_lc, SUSPICIOUS_FILE_EXTS):
            add("download_ext", "URL points to a potentially dangerous downloadable file type.")

        # 17) Redirect-like parameters
        if self._has_redirect_param(query_lc):
            add("redirect_param", "URL contains redirect parameters (may be used to bounce users to phishing pages).")

        # 18) Trusted brand mention in hostname (look-alike)
        if self._mentions_trusted_brand(host_lc) and not self._is_trusted_host(host_lc):
            add("trusted_brand_in_host", "Hostname mentions an official brand/service but is not an official domain (look-alike risk).")

        # 19) Trusted brand mention in path/query
        if self._mentions_trusted_brand(full) and not self._is_trusted_host(host_lc):
            add("trusted_brand_in_path", "URL mentions an official brand/service in its path/query (possible impersonation).")

        # 20) Nested scheme inside URL
        if ("http://" in path_lc or "https://" in path_lc or "http://" in query_lc or "https://" in query_lc):
            add("nested_scheme", "URL contains a nested scheme (http(s)://) inside path or query.")

        # 21) Double-slash in path
        if "//" in path_lc.strip("/"):
            add("double_slash_path", "URL path contains repeated '//' which can be used for confusion/obfuscation.")

        # 22) Encoded URL indicators
        if ("%3a%2f%2f" in query_lc) or ("%2f%2f" in query_lc):
            add("encoded_url", "URL query appears to contain an encoded URL (common in redirects).")

        score = max(0, min(score, 100))
        label, color = self._label_for_score(score)
        verdict, recommendation, confidence = self._verdict_for_score(score)

        return ScanResult(
            url=url_original,
            normalized_url=normalized,
            hostname=hostname,
            score=score,
            label=label,
            verdict=verdict,
            recommendation=recommendation,
            confidence=confidence,
            reasons=reasons,
            features=features,
            valid=True,
            color=color,
        )

    # ========= Helpers ========= #

    @staticmethod
    def _safe_parse(url: str):
        try:
            p = urlparse(url)
            if not p.scheme or not p.netloc:
                return None
            return p
        except Exception:
            return None

    @staticmethod
    def _normalize_url(url: str) -> str:
        u = url.strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
            u = "http://" + u

        p = urlparse(u)
        scheme = (p.scheme or "http").lower()

        host = (p.hostname or "").strip(".")
        port = p.port

        userinfo = ""
        if p.username:
            userinfo += p.username
            if p.password:
                userinfo += f":{p.password}"
            userinfo += "@"

        host_out = host.lower()

        # Remove default ports for cleaner normalization
        if port in (80, 443):
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                port = None

        if port is None:
            netloc_out = f"{userinfo}{host_out}"
        else:
            netloc_out = f"{userinfo}{host_out}:{port}"

        path = p.path or ""
        if path and not path.startswith("/"):
            path = "/" + path

        return urlunparse((scheme, netloc_out, path, p.params, p.query, p.fragment))

    @staticmethod
    def _contains_any(text: str, keywords: List[str]) -> bool:
        return any(k in text for k in keywords)

    @staticmethod
    def _ends_with_any(text: str, suffixes: set[str]) -> bool:
        return any(text.endswith(s) for s in suffixes)

    @staticmethod
    def _has_redirect_param(query: str) -> bool:
        if not query:
            return False
        for part in query.split("&"):
            if not part:
                continue
            key = part.split("=", 1)[0].strip().lower()
            if key in REDIRECT_PARAM_KEYS:
                return True
        return False

    @staticmethod
    def _label_for_score(score: int) -> Tuple[str, str]:
        if score >= HIGH_RISK_THRESHOLD:
            return "High Risk (Possible Phishing)", COLOR_RED
        if score >= MEDIUM_RISK_THRESHOLD:
            return "Medium Risk (Be Careful)", COLOR_YELLOW
        return "Low Risk (Likely Safe)", COLOR_GREEN

    @staticmethod
    def _verdict_for_score(score: int) -> Tuple[str, str, int]:
        # Confidence is a UI-friendly indicator, not a scientific probability.
        if score >= HIGH_RISK_THRESHOLD:
            return (
                "PHISHING",
                "Do NOT open. If already opened, do not enter credentials and close it.",
                min(99, 60 + (score - HIGH_RISK_THRESHOLD)),
            )
        if score >= MEDIUM_RISK_THRESHOLD:
            return (
                "SUSPICIOUS",
                "Open with caution. Avoid logging in and verify the domain carefully.",
                max(55, score),
            )
        return (
            "SAFE",
            "Likely safe. Still be careful with personal data.",
            max(50, 90 - score),
        )

    @staticmethod
    def _invalid_result(url: str, message: str) -> ScanResult:
        return ScanResult(
            url=url,
            normalized_url="",
            hostname="",
            score=100,
            label="Invalid URL",
            verdict="INVALID",
            recommendation="Do not open. Provide a complete and valid URL.",
            confidence=100,
            reasons=[message],
            features={},
            valid=False,
            color=COLOR_RED,
        )

    @staticmethod
    def _is_ip_host(host: str) -> bool:
        if not host:
            return False
        if IPV4_REGEX.match(host):
            try:
                return all(0 <= int(part) <= 255 for part in host.split("."))
            except Exception:
                return False
        if ":" in host and all(c in "0123456789abcdef:" for c in host.lower()):
            return True
        return False

    @staticmethod
    def _digit_ratio(host: str) -> float:
        if not host:
            return 0.0
        digits = sum(ch.isdigit() for ch in host)
        return digits / max(len(host), 1)

    @staticmethod
    def _tld(host: str) -> Optional[str]:
        if not host or "." not in host:
            return None
        return host.rsplit(".", 1)[-1]

    def _is_trusted_host(self, host: str) -> bool:
        h = (host or "").lower().strip(".")
        if h in self.trusted_domains:
            return True
        for suffix in self.trusted_suffixes:
            if h == suffix or h.endswith("." + suffix):
                return True
        return False

    def _mentions_trusted_brand(self, text: str) -> bool:
        t = (text or "").lower()
        return any(k in t for k in self.gov_keywords)


# ========= UI ========= #

def print_header() -> None:
    print(COLOR_CYAN + COLOR_BOLD)
    print("=======================================")
    print("           LinkGuard - Scanner          ")
    print("=======================================")
    print(COLOR_RESET)


def print_result(result: ScanResult, *, show_features: bool = False) -> None:
    print("\n" + "-" * 45)
    print(COLOR_BOLD + "Scan Result" + COLOR_RESET)
    print("-" * 45)

    if not result.valid:
        print(f"{COLOR_RED}{result.label}{COLOR_RESET}")
        for r in result.reasons:
            print(f"- {r}")
        return

    print(f"Input URL       : {result.url}")
    print(f"Normalized URL  : {result.normalized_url}")
    print(f"Hostname        : {result.hostname}")
    print(f"Risk Level      : {result.color}{result.label}{COLOR_RESET}")
    print(f"Score           : {result.score} / 100")
    print(f"Verdict         : {COLOR_BOLD}{result.verdict}{COLOR_RESET} (Confidence: {result.confidence}%)")
    print(f"Recommendation  : {result.recommendation}")

    if result.reasons:
        print("\nReasons:")
        for r in result.reasons:
            print(f"- {r}")

    if show_features and result.features:
        print("\nScore Breakdown:")
        for k, v in sorted(result.features.items(), key=lambda x: x[1], reverse=True):
            print(f"- {k}: +{v}")


def write_csv(results: List[ScanResult], out_path: str) -> None:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "input_url",
            "normalized_url",
            "hostname",
            "score",
            "label",
            "verdict",
            "confidence",
            "recommendation",
            "reasons",
        ])
        for r in results:
            w.writerow([
                r.url,
                r.normalized_url,
                r.hostname,
                r.score,
                r.label,
                r.verdict,
                r.confidence,
                r.recommendation,
                " | ".join(r.reasons),
            ])


def run_interactive(scanner: LinkGuardScanner, show_features: bool) -> int:
    print_header()
    print("Enter a URL to scan (or type 'exit' to quit).\n")

    while True:
        try:
            url = input("URL> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n\nExiting LinkGuard. Goodbye!")
            return 0

        if url.lower() in {"exit", "quit", "q"}:
            print("\nExiting LinkGuard. Goodbye!")
            return 0

        result = scanner.analyze(url)
        print_result(result, show_features=show_features)


def run_batch(scanner: LinkGuardScanner, urls: List[str], as_json: bool, show_features: bool, csv_path: Optional[str]) -> int:
    results = [scanner.analyze(u) for u in urls]

    if csv_path:
        write_csv(results, csv_path)

    if as_json:
        payload = [asdict(r) for r in results]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    for r in results:
        print_result(r, show_features=show_features)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="LinkGuard – Smart URL Safety Scanner (offline heuristics)")
    p.add_argument("urls", nargs="*", help="One or more URLs to scan. If omitted, interactive mode starts.")
    p.add_argument("--json", action="store_true", help="Output results as JSON (batch mode).")
    p.add_argument("--features", action="store_true", help="Show score breakdown by feature.")
    p.add_argument("--csv", metavar="PATH", help="Export results to CSV at PATH (batch mode).")
    p.add_argument("--web", action="store_true", help="Run the cybersecurity-themed web interface.")
    p.add_argument("--host", default="127.0.0.1", help="Web host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=5000, help="Web port (default: 5000)")
    p.add_argument("--debug", action="store_true", help="Enable Flask debug mode (web only)")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    scanner = LinkGuardScanner()

    if getattr(args, "web", False):
        return run_web(scanner, host=args.host, port=args.port, debug=args.debug)

    if args.urls:
        return run_batch(scanner, args.urls, as_json=args.json, show_features=args.features, csv_path=args.csv)

    return run_interactive(scanner, show_features=args.features)


if __name__ == "__main__":
    raise SystemExit(main())# LinkGuard
