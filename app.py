"""ScamShield web app. Run: gunicorn app:app --workers 2 --threads 4 --timeout 120"""
import os
import hmac
import base64
import requests
import re
import time
import threading
from flask import Flask, jsonify, request, Response

import tools
import agent

# ---- Updates kept inside app.py ----
# 1. The old default AI model was shut down by Groq.
if agent.LLM_MODEL == "llama-3.3-70b-versatile":
    agent.LLM_MODEL = "openai/gpt-oss-120b"

# 2. Hindi and Hinglish versions of the single-trick detectors.
# the same tricks in Hindi and Hinglish
def _no_hindi_negation(text, m):
    near = text[max(0, m.start() - 20):m.end() + 25].lower()
    return not re.search(r"\b(mat|na|nahi|nahin|never|not)\b|(?<![\u0900-\u097F])(मत|न|ना|नहीं)(?![\u0900-\u097F])", near)


LOCAL = {
    "code_by_mistake": r"(galti se).{0,40}(code|otp)|(code|otp).{0,30}galti se|गलती से.{0,40}(कोड|ओटीपी|OTP)",
    "forward_sms": r"(sms|message|msg).{0,25}\d{10}.{0,10}(par|pe|ko) (forward|bhej)|(SMS|मैसेज|संदेश).{0,30}\d{10}.{0,15}(भेजें|भेजो|फ़ॉरवर्ड)",
    "card_secrets": r"(cvv|card number|atm pin).{0,25}(batao|bataye|batayein|bataiye|bhejo|bhejen|share kar)|(CVV|कार्ड नंबर|ATM पिन|एटीएम पिन).{0,25}(बताएं|बताइए|बताओ|भेजें|भेजो)",
    "id_photo": r"(aadhaa?r|pan).{0,20}(photo|copy).{0,20}(bhejo|bhejen|bhejiye|send kar)|(आधार|पैन).{0,20}(फोटो|फ़ोटो|कॉपी).{0,20}(भेजें|भेजो|भेजिए)",
    "test_payment": r"(verify|verification|activate|chalu).{0,30}(rs\.?|₹) ?(1|2|5|10)\b.{0,20}(bhejo|bhejen|pay kar)|(चालू|वेरिफाई|सत्यापन).{0,30}(₹|रु\.?) ?(1|2|5|10)(?!\d).{0,20}(भेजें|भेजो|भुगतान)",
    "press_key": r"(1|9) (dabaye|dabayein|dabao|dabaiye)|(1|9) (दबाएं|दबाएँ|दबाओ|दबाइए)",
    "not_you": r"(aapne nahi|apne nahi).{0,30}(click|link)|आपने नहीं.{0,40}(क्लिक|लिंक)",
}
for _k, _w, _c, _rx, _g, _en, _hi in getattr(tools, "EXTRA", []):
    if _k in LOCAL:
        _guard = _no_hindi_negation if _k in ("forward_sms", "card_secrets", "id_photo", "test_payment") else None
        tools._COMPILED.append((_k, _w, re.compile(LOCAL[_k], re.I), _guard, _en))

app = Flask(__name__)
tools.init_db()
RATE = int(os.environ.get("RATE_PER_MIN", "0"))
_hits, _lock = {}, threading.Lock()


def limited(ip):
    now = time.time()
    with _lock:
        q = [t for t in _hits.get(ip, []) if now - t < 60]
        hit = RATE > 0 and len(q) >= RATE
        if not hit:
            q.append(now)
        _hits[ip] = q
    return hit


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/api/analyze")
def analyze():
    ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if len(text) < 8:
        return jsonify({"error": "Paste the message you want to check."}), 400
    if limited(ip):
        return jsonify({"error": "Too many checks. Please wait a minute."}), 429
    try:
        return jsonify(agent.analyze(text, data.get("level"), **({"record": False} if data.get("private") else {})))
    except Exception as e:
        print("scamshield: analyze failed:", repr(e))
        return jsonify({"error": "Something went wrong. Please try again."}), 500


HELPER_PROMPT = ("You are Deep OQ, a small helper inside ScamShield, an Indian scam-checking site. Answer only questions about "
    "scams, online safety and using this site. Reply in the user's language, in at most 80 simple words. Never ask for OTPs, PINs "
    "or passwords. Never promise that something is safe. If money was lost, say to call 1930 and the bank now.")
_helper_hits = {}


@app.post("/api/helper")
def helper():
    ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")
    q = str((request.get_json(silent=True) or {}).get("q") or "").strip()[:600]
    if not q:
        return jsonify({"a": "Type a question first."}), 400
    with _lock:
        recent = [t for t in _helper_hits.get(ip, []) if time.time() - t < 60]
        _helper_hits[ip] = recent + [time.time()]
    if len(recent) >= 6:
        return jsonify({"a": "Please wait a minute and ask again."}), 429
    try:
        r = requests.post(agent.LLM_BASE_URL + "/chat/completions",
            headers={"Authorization": "Bearer " + agent.LLM_API_KEY},
            json={"model": agent.LLM_MODEL, "max_tokens": 1000, "messages": [
                {"role": "system", "content": HELPER_PROMPT}, {"role": "user", "content": q}]}, timeout=40)
        r.raise_for_status()
        a = (r.json()["choices"][0]["message"].get("content") or "").strip()
        if a:
            return jsonify({"a": a})
    except Exception as e:
        res = getattr(e, "response", None)
        code = res.status_code if res is not None else type(e).__name__
        print("scamshield: helper failed:", code, res.text[:300] if res is not None else "")
    else:
        code = "empty reply"
    if not agent.LLM_API_KEY:
        code = "no API key"
    return jsonify({"a": "The helper is not available now (%s). If you lost money, call 1930 and your bank." % code}), 503


# ---- Installable app: logo, manifest and service worker ----
ICONS = {192: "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",
         512: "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"}


@app.get("/icon-<int:n>.png")
def app_icon(n):
    return Response(base64.b64decode(ICONS.get(n, ICONS[192])), mimetype="image/png")


@app.get("/manifest.json")
def manifest():
    return jsonify({"name": "ScamShield", "short_name": "ScamShield", "start_url": "/", "display": "standalone",
                    "background_color": "#0d1440", "theme_color": "#0d1440",
                    "icons": [{"src": "/icon-%d.png" % n, "sizes": "%dx%d" % (n, n), "type": "image/png",
                               "purpose": "any maskable"} for n in ICONS]})


@app.get("/sw.js")
def service_worker():
    js = ("self.addEventListener('fetch',e=>{if(e.request.mode!=='navigate')return;e.respondWith(fetch(e.request).catch(()=>"
          "new Response('<meta charset=utf-8><h2>You are offline</h2><p>Connect to the internet to check a message. "
          "If you lost money, call 1930.</p>',{headers:{'Content-Type':'text/html'}})))})")
    return Response(js, mimetype="application/javascript")


# ---- Jira: turn a checked message into a ticket (team members only) ----
def jira_config():
    c = {k: os.environ.get("JIRA_" + k, "").strip() for k in ("SITE", "EMAIL", "API_TOKEN", "PROJECT", "PASSCODE")}
    c["SITE"] = c["SITE"].replace("https://", "").strip("/")
    ok = all(c.values()) and c["SITE"].endswith(".atlassian.net") and "/" not in c["SITE"] and len(c["PASSCODE"]) >= 8
    return c if ok else None


_jira_tries = []


@app.route("/api/jira", methods=["GET", "POST"])
def jira_ticket():
    c = jira_config()
    if request.method == "GET":
        return jsonify({"on": bool(c)})
    if not c:
        return jsonify({"error": "Jira is not set up."}), 404
    with _lock:      # one shared limit, so the passcode cannot be guessed quickly
        _jira_tries[:] = [t for t in _jira_tries if time.time() - t < 60]
        if len(_jira_tries) >= 5:
            return jsonify({"error": "Too many tries. Wait a minute."}), 429
        _jira_tries.append(time.time())
    d = request.get_json(silent=True) or {}
    if not hmac.compare_digest(str(d.get("passcode", "")).encode(), c["PASSCODE"].encode()):
        return jsonify({"error": "Wrong team passcode."}), 403
    verdict = str(d.get("verdict", "unknown")).replace("_", " ")[:40]
    lines = ["ScamShield result: " + verdict] + ["Warning: " + str(x)[:300] for x in list(d.get("signs") or [])[:30]]
    lines += ["Reported message:", str(d.get("text", ""))[:5000] or "(empty)"]
    doc = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": x}]} for x in lines]}
    try:
        r = requests.post("https://%s/rest/api/3/issue" % c["SITE"], auth=(c["EMAIL"], c["API_TOKEN"]), timeout=20,
                          json={"fields": {"project": {"key": c["PROJECT"]}, "issuetype": {"name": "Task"},
                                           "summary": "Suspicious message: " + verdict, "description": doc}})
        if r.status_code != 201:
            print("scamshield: jira failed:", r.status_code, r.text[:300])
            return jsonify({"error": "Jira refused the ticket (%s)." % r.status_code}), 502
        key = r.json()["key"]
    except (requests.RequestException, ValueError, KeyError):
        return jsonify({"error": "Could not reach Jira."}), 502
    return jsonify({"key": key})


@app.get("/api/radar")
def radar():
    r = tools.radar()
    r["recent"] = tools.query("SELECT ts, verdict, score, mode FROM analyses ORDER BY id DESC LIMIT 8")
    r["mode"] = "llm" if agent.LLM_API_KEY else "safe-mode"
    return jsonify(r)


HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>ScamShield: check a suspicious message</title>
<link rel="manifest" href="/manifest.json"><link rel="icon" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png">
<meta name="theme-color" content="#0d1440">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Hind:wght@400;500;600;700&family=Yatra+One&display=swap" rel="stylesheet">
<style>
:root{
  --desk:#141c4d;--desk2:#1b2559;--desk-line:#2f3b8a;--ink:#1a2260;--paper:#f2f4fb;--rule:#d3d9ee;--margin:#e7a0aa;
  --mark:#ffe14d;--tx:#eaeeff;--mut:#a3aedc;
  --c-scam:#cf1f3a;--c-likely_scam:#d9541c;--c-suspicious:#a86d00;--c-no_red_flags:#157a52;
  --display:'Yatra One','Hind','Noto Sans Devanagari',Georgia,serif;
  --body:'Hind','Noto Sans Devanagari',system-ui,-apple-system,'Segoe UI',sans-serif;
}
*{box-sizing:border-box}
html{background:var(--desk)}
body{margin:0;background:var(--desk);color:var(--tx);font:400 17px/1.6 var(--body);-webkit-font-smoothing:antialiased}
.wrap{max-width:980px;margin:0 auto;padding:0 20px 56px}
:focus-visible{outline:3px solid var(--mark);outline-offset:3px;border-radius:4px}
button{font:inherit;cursor:pointer}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}

/* header */
header{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:20px 0}
.brand{display:flex;align-items:center;gap:10px;font:400 1.5rem/1 var(--display)}
.brand svg{width:34px;height:34px}
.lang{display:inline-flex;border:1px solid var(--desk-line);border-radius:999px;padding:3px}
.lang button{border:0;background:transparent;color:var(--mut);padding:6px 16px;border-radius:999px;font-weight:600}
.lang button[aria-pressed="true"]{background:var(--paper);color:var(--ink)}

/* hero */
.hero{padding:22px 0 26px}
h1{font:400 clamp(2.1rem,6vw,3.6rem)/1.08 var(--display);margin:0 0 12px;max-width:15em}
.sub{margin:0;color:var(--mut);font-size:1.12rem;max-width:34em}

/* message slip */
.slip{position:relative;background:var(--paper);color:var(--ink);border-radius:6px;padding:20px 22px 12px 62px;
  box-shadow:0 22px 40px -22px #04072a,0 1px 0 #fff inset}
.slip::before{content:"";position:absolute;left:46px;top:0;bottom:0;width:2px;background:var(--margin)}
.slip .holes{position:absolute;left:14px;top:0;bottom:0;width:16px;display:flex;flex-direction:column;justify-content:space-around;padding:30px 0}
.slip .holes i{display:block;width:16px;height:16px;border-radius:50%;background:var(--desk);box-shadow:inset 0 2px 3px #0008}
.stampbar{height:0;transition:height .25s}
.slip.done .stampbar{height:70px}
textarea,.view{display:block;width:100%;min-height:192px;margin:0;padding:0;border:0;background:transparent;color:var(--ink);
  font:500 1.12rem/32px var(--body);background-image:repeating-linear-gradient(transparent 0 31px,var(--rule) 31px 32px);background-attachment:local;
  caret-color:var(--c-scam)}
textarea{resize:vertical;outline:none}
textarea::placeholder{color:#7d87b8}
.view{white-space:pre-wrap;overflow-wrap:anywhere}
.slip.done textarea{display:none}.slip:not(.done) .view{display:none}
mark.m{background:linear-gradient(transparent 12%,var(--mark) 12%,var(--mark) 92%,transparent 92%);color:var(--ink);padding:0 2px;margin:0 -2px;
  border-radius:3px;text-decoration:underline wavy var(--c-scam) 1.5px;text-underline-offset:5px;-webkit-box-decoration-break:clone;box-decoration-break:clone}
.slipfoot{display:flex;justify-content:space-between;gap:12px;align-items:center;padding:8px 0 4px;font-size:.88rem;color:#58629a}
.slip.busy::after{content:"";position:absolute;left:0;right:0;height:3px;background:linear-gradient(90deg,transparent,#3d57ff,transparent);animation:sweep 1.5s ease-in-out infinite}
@keyframes sweep{0%,100%{top:6%}50%{top:94%}}

/* stamp */
.stamp{position:absolute;right:20px;top:16px;transform:rotate(-7deg);transform-origin:center;border:4px double currentColor;border-radius:10px;padding:6px 16px 4px;
  text-align:center;mix-blend-mode:multiply;filter:url(#rough);opacity:.93;pointer-events:none;visibility:hidden}
.slip.done .stamp{visibility:visible}
.stamp b{display:block;font:400 clamp(1.5rem,4.2vw,2.3rem)/1.05 var(--display);letter-spacing:.03em}
.stamp small{display:block;font:600 .72rem/1.3 var(--body);letter-spacing:.06em}
.stamp.slam{animation:slam .55s cubic-bezier(.2,1.5,.35,1) both}
@keyframes slam{0%{transform:rotate(-7deg) scale(2.4);opacity:0}55%{opacity:1}100%{transform:rotate(-7deg) scale(1);opacity:.93}}
.ink-scam{color:var(--c-scam)}.ink-likely_scam{color:var(--c-likely_scam)}.ink-suspicious{color:var(--c-suspicious)}.ink-no_red_flags{color:var(--c-no_red_flags)}

/* controls */
.controls{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-top:16px}
.try{display:flex;flex-wrap:wrap;gap:8px;align-items:center;color:var(--mut);font-size:.95rem}
.meters{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:14px 0 4px}
.meter{background:var(--desk2);border:1px solid var(--desk-line);border-radius:10px;padding:8px 10px;font-size:.8rem;color:var(--mut)}
.meter i{display:block;height:6px;border-radius:4px;background:#2a3680;margin-top:6px;overflow:hidden}
.meter i b{display:block;height:100%;border-radius:4px;background:var(--mark)}
.meter.hot i b{background:#ff6b81}
li.ok{color:#8fe9bf}
@media(max-width:640px){.meters{grid-template-columns:repeat(2,1fr)}}
.chip{border:1px dashed #46549f;background:transparent;color:#cfd7ff;padding:5px 13px;border-radius:999px}
.chip:hover{background:var(--desk2)}
.btns{display:flex;gap:10px;flex-wrap:wrap}
.go{background:var(--mark);color:var(--ink);border:0;border-radius:10px;padding:12px 26px;font-weight:700;font-size:1.05rem;box-shadow:0 3px 0 #b89a00}
.go:hover{background:#ffe96f}.go:active{transform:translateY(2px);box-shadow:0 1px 0 #b89a00}.go:disabled{opacity:.65;cursor:wait}
.ghost{background:transparent;color:#cfd7ff;border:1px solid var(--desk-line);border-radius:10px;padding:11px 18px;font-weight:500}
.ghost:hover{background:var(--desk2)}
.status{min-height:1.6em;margin:12px 0 0;color:var(--mut)}
.status.err{color:#ffb4bf}

/* result */
.result{margin-top:18px}
.explain{font:400 1.45rem/1.4 var(--display);margin:0 0 4px;max-width:30em}
.conf{color:var(--mut);margin:0 0 16px}
.urgent{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;background:var(--c-scam);color:#fff;border-radius:10px;padding:14px 18px;margin:0 0 16px}
.urgent p{margin:0;font-weight:600;max-width:40em}
.urgent a{color:var(--ink);background:var(--paper);text-decoration:none;font-weight:700;border-radius:8px;padding:8px 16px}
.urgent a.plain{background:transparent;color:#fff;text-decoration:underline;padding:8px 4px}
.cols{display:grid;gap:16px;grid-template-columns:1fr}
@media(min-width:780px){.cols{grid-template-columns:1fr 1fr}}
.panel{background:var(--desk2);border:1px solid var(--desk-line);border-radius:12px;padding:18px 20px}
.panel h2{font:400 1.2rem/1.2 var(--display);margin:0 0 10px}
.panel ul,.panel ol{margin:0;padding:0;list-style:none}
.panel li{position:relative;padding:6px 0 6px 28px}
.warn li::before{content:"";position:absolute;left:0;top:13px;width:16px;height:9px;background:var(--mark);border-radius:2px}
.todo{counter-reset:s}.todo li{counter-increment:s}
.todo li::before{content:counter(s);position:absolute;left:0;top:7px;width:20px;height:20px;border-radius:50%;background:var(--paper);color:var(--ink);font-weight:700;font-size:.8rem;display:grid;place-items:center}
.muted{color:var(--mut)}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0 0}
details.how{margin-top:16px}
details.how>summary{cursor:pointer;color:var(--mut);padding:6px 0}
.tl{margin:10px 0 0;padding:0 0 0 18px;border-left:2px solid var(--desk-line);list-style:none}
.tl li{position:relative;padding:0 0 14px 18px}
.tl li::before{content:"";position:absolute;left:-26px;top:7px;width:10px;height:10px;border-radius:50%;background:var(--mark)}
.tl li.g::before{background:#7fe0ff}
.tl b{font-weight:600}.tl p{margin:2px 0 0;color:var(--mut);font-size:.95rem;overflow-wrap:anywhere}
.tl details summary{cursor:pointer;color:#8c97cf;font-size:.85rem;margin-top:4px}
.tl pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0e1440;border-radius:8px;padding:10px;font-size:.78rem;max-height:200px;overflow:auto;margin:6px 0 0}

/* radar */
.radar{margin-top:32px}
.radar p.muted{margin:0 0 12px}
.row{display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;padding:7px 0;border-top:1px solid var(--desk-line)}
.row:first-of-type{border-top:0}
.bar{height:8px;border-radius:99px;background:#0f1642;overflow:hidden}.bar i{display:block;height:100%;border-radius:99px}
.val{font-weight:500;overflow-wrap:anywhere}
.foot{margin-top:28px;color:var(--mut);font-size:.9rem;max-width:44em}
@media(max-width:520px){.slip{padding-left:50px}.slip::before{left:36px}.slip .holes{left:8px}.explain{font-size:1.25rem}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}

/* redesign */
:root{--desk:#0d1440;--desk2:#18215a;--desk-line:#34419a}
body{background:radial-gradient(900px 500px at 85% -80px,#3347c955,transparent),radial-gradient(700px 500px at -10% 30%,#7b2ff730,transparent),var(--desk)}
.hero{padding:30px 0 22px}
.slip{border-radius:16px;box-shadow:0 30px 60px -28px #000,0 0 0 1px #ffffff55 inset}
.sens{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;margin:0 0 16px}
.sens small{flex-basis:100%;color:var(--mut)}
.seg{display:inline-flex;gap:4px;padding:4px;border-radius:999px;background:#080d2e;border:1px solid var(--desk-line)}
.seg button{border:0;border-radius:999px;padding:7px 18px;background:transparent;color:var(--mut);font-weight:600}
.seg button[aria-pressed="true"]{background:var(--mark);color:var(--ink)}
.go{border-radius:999px;padding:13px 34px}.ghost,.chip{border-radius:999px}
.panel{border-radius:18px;background:linear-gradient(160deg,#1f2a6e,#151d50)}
.urgent{border-radius:16px;box-shadow:0 18px 34px -20px #ff3355}
.explain{font-size:1.65rem}
.conf{display:inline-block;padding:4px 14px;border-radius:999px;border:1px solid var(--desk-line);background:#080d2e}
.meter{border-radius:14px}
.sos{margin:0 0 14px;padding:12px 18px;border:2px solid #ff4d63;border-radius:14px}.sos summary{cursor:pointer;font-weight:700}.sos li{margin:8px 0}.sos a{color:inherit;font-weight:700}.priv{margin:0 0 14px;font-size:.85rem;color:var(--mut)}
</style></head><body>

<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<filter id="rough" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" seed="4" result="n"/>
<feDisplacementMap in="SourceGraphic" in2="n" scale="2.6"/></filter></defs></svg>

<div class="wrap">
<header>
  <div class="brand"><img src="/icon-192.png" alt="" width="40" height="40" style="border-radius:10px">ScamShield</div>
  <div class="lang" role="group" aria-label="Language"><button id="en" aria-pressed="true">English</button><button id="hi" aria-pressed="false">हिंदी</button></div>
</header>

<section class="hero"><h1 id="hero"></h1><p class="sub" id="sub"></p></section>

<details class="sos"><summary data-en="🆘 I already paid or shared my OTP" data-hi="🆘 मैंने पैसे भेज दिए या OTP बता दिया"></summary><ol><li data-en="Call 1930 now. Acting fast gives the best chance of stopping the money." data-hi="अभी 1930 पर कॉल करें। जल्दी करने पर पैसा रुकने की संभावना सबसे ज़्यादा होती है।"></li><li data-en="Call your bank using the number on your card or in its app. Ask them to block the card, UPI or account." data-hi="कार्ड या बैंक ऐप पर दिए नंबर से बैंक को कॉल करें। कार्ड, UPI या खाता ब्लॉक करवाएं।"></li><li data-en="Change your banking and UPI PIN and passwords. Remove any app the caller asked you to install." data-hi="बैंक और UPI का PIN और पासवर्ड बदलें। कॉल करने वाले ने जो ऐप डलवाया हो, उसे हटाएं।"></li><li data-en="Keep screenshots, numbers and transaction IDs. Do not delete the chat." data-hi="स्क्रीनशॉट, नंबर और ट्रांज़ैक्शन ID संभालकर रखें। चैट न मिटाएं।"></li><li data-en="File a complaint at cybercrime.gov.in." data-hi="cybercrime.gov.in पर शिकायत दर्ज करें।"></li><li data-en="Ignore anyone who offers to recover your money for a fee. That is another scam." data-hi="जो फ़ीस लेकर पैसा वापस दिलाने की बात करे, उस पर भरोसा न करें। यह भी ठगी है।"></li></ol><a href="tel:1930">1930</a> · <a href="https://cybercrime.gov.in" target="_blank" rel="noopener">cybercrime.gov.in</a></details>
<p class="priv" data-en="Privacy: your message may be sent to an AI service for checking. Links, phone numbers and UPI IDs from risky messages are saved. Remove OTPs, passwords and personal details first." data-hi="गोपनीयता: जांच के लिए आपका संदेश AI सेवा को भेजा जा सकता है। खतरनाक संदेशों के लिंक, फ़ोन नंबर और UPI ID सहेजे जाते हैं। पहले OTP, पासवर्ड और निजी जानकारी हटा दें।"></p>
<details class="quiz"><summary>🎯 Spot the scam: test yourself</summary><p id="qm"></p>
<button class="ghost" data-a="1">Scam</button> <button class="ghost" data-a="0">Genuine</button>
<p id="qr" aria-live="polite"></p><button class="ghost" id="qn" hidden>Next</button></details>
<div class="sens" role="group" aria-labelledby="sl">
  <span id="sl" data-en="How strict should the check be?" data-hi="जांच कितनी सख्त हो?"></span>
  <div class="seg"><button data-l="normal" data-en="Normal" data-hi="सामान्य"></button><button data-l="high" data-en="High" data-hi="अधिक"></button><button data-l="max" data-en="Maximum" data-hi="सबसे सख्त"></button></div>
  <small data-en="Stricter levels catch fainter signs but can also flag genuine messages." data-hi="सख्त स्तर हल्के संकेत भी पकड़ते हैं, पर असली संदेश भी चिह्नित हो सकते हैं।"></small>
</div>
<section aria-label="Message">
  <div class="slip" id="slip">
    <div class="holes" aria-hidden="true"><i></i><i></i><i></i></div>
    <div class="stampbar"></div>
    <div class="stamp" id="stamp" role="img"><b id="stampTxt"></b><small id="stampDate"></small></div>
    <textarea id="t" spellcheck="false"></textarea>
    <div class="view" id="view"></div>
    <div class="slipfoot"><span id="priv"></span><span id="count">0</span></div>
  </div>
  <div class="controls">
    <div class="try"><span id="tryLbl"></span><span id="ex" style="display:contents"></span></div>
    <div class="btns"><label class="ghost" for="shot" tabindex="0" id="shotBtn" data-en="📷 Read a screenshot" data-hi="📷 स्क्रीनशॉट पढ़ें"></label><input type="file" id="shot" accept="image/*" hidden><button class="ghost" id="paste"></button><button class="go" id="go"></button></div>
  </div>
  <p class="status" id="status" role="status"></p>
</section>

<section class="result" id="res" hidden aria-live="polite">
  <p class="explain" id="explain"></p><p class="conf" id="conf"></p><div class="meters" id="meters" aria-label="Risk breakdown"></div>
  <div class="urgent" id="urgent" hidden><p id="urgentTxt"></p><div><a id="call" href="tel:1930">1930</a> <a class="plain" id="report" href="https://cybercrime.gov.in" target="_blank" rel="noopener">cybercrime.gov.in</a></div></div>
  <div class="cols">
    <section class="panel"><h2 id="hWarn"></h2><ul class="warn" id="warn"></ul></section>
    <section class="panel"><h2 id="hTodo"></h2><ol class="todo" id="todo"></ol></section>
  </div>
  <div class="actions"><button class="ghost" id="copy"></button><button class="ghost" id="share"></button><button class="ghost" id="again"></button><button class="ghost" id="jira" hidden>🎫 Create Jira ticket</button><button class="ghost" id="speak" data-en="🔊 Read aloud" data-hi="🔊 पढ़कर सुनाएं"></button><button class="ghost" id="complaint" data-en="📝 Copy complaint draft" data-hi="📝 शिकायत का मसौदा कॉपी करें"></button></div>
  <details class="how"><summary id="how"></summary><ol class="tl" id="tl"></ol></details>
</section>

<section class="panel radar" aria-label="Scam radar"><h2 id="hRadar"></h2><p class="muted" id="radarSub"></p><div id="radar"></div></section>
<p class="foot" id="foot"></p>
</div>

<script>
let level='high';
const $=s=>document.querySelector(s);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const D={
en:{hero:'Got a message that feels off?',sub:'Paste it below. ScamShield reads the wording, follows the links and tells you what it found.',
 ph:'Paste the SMS, WhatsApp or email text here',check:'Check message',paste:'Paste from clipboard',tryLbl:'Try an example:',ex:['Bank KYC','Job offer','Real OTP SMS'],
 priv:'Your message is never stored.',busy:['Reading the message','Following the links','Checking how old the website is','Looking up earlier reports'],
 warn:'Warning signs',todo:'What to do now',none:'Nothing in this message matched a known scam pattern.',conf:'Confidence',
 copy:'Copy result',copied:'Copied',share:'Share on WhatsApp',again:'Check another message',how:'See how it was checked',
 urgent:'Already paid money or shared an OTP? Call 1930 now and report it.',call:'Call 1930',
 radar:'Scam radar',radarSub:'Links, numbers and UPI IDs this app has flagged so far.',nothing:'Nothing flagged yet.',checks:'messages checked',check1:'message checked',
 foot:'ScamShield can be wrong. Never share your OTP or PIN, and confirm anything important in your bank’s official app.',
 short:'Paste a longer message first.',net:'Could not reach the server. Check your connection and try again.',checked:'Checked',
 t:{extract_entities:'Found links, numbers and UPI IDs',scan_patterns:'Compared the wording with known scams',check_url:'Investigated a link',lookup_reports:'Looked for earlier reports'},
 age:'website age',days:'days',unknown:'unknown',risk:'risk score',links:'links',phones:'phone numbers',upis:'UPI IDs',matches:'matches',prev:'earlier reports',raw:'raw data',guard:'Safety rules',
 V:{scam:'SCAM',likely_scam:'LIKELY SCAM',suspicious:'SUSPICIOUS',no_red_flags:'NO RED FLAGS'},
 meter:{pressure:'Pressure',money:'Money ask',credentials:'Secrets / data',impersonation:'Impersonation',link:'Link & text tricks'},
 vlabel:{scam:'Scam',likely_scam:'Likely scam',suspicious:'Suspicious',no_red_flags:'No obvious red flags'}},
hi:{hero:'कोई संदेश अजीब लग रहा है?',sub:'नीचे चिपकाएं। ScamShield शब्दों को पढ़ेगा, लिंक की जांच करेगा और बताएगा कि क्या मिला।',
 ph:'SMS, WhatsApp या ईमेल का टेक्स्ट यहां चिपकाएं',check:'जांचें',paste:'क्लिपबोर्ड से चिपकाएं',tryLbl:'उदाहरण आज़माएं:',ex:['बैंक KYC','जॉब ऑफर','असली OTP SMS'],
 priv:'आपका संदेश कभी सेव नहीं होता।',busy:['संदेश पढ़ा जा रहा है','लिंक खोले जा रहे हैं','वेबसाइट कितनी पुरानी है, जांच रहे हैं','पुरानी रिपोर्ट देख रहे हैं'],
 warn:'खतरे के संकेत',todo:'अब क्या करें',none:'इस संदेश में किसी जाने-पहचाने स्कैम का पैटर्न नहीं मिला।',conf:'भरोसा',
 copy:'नतीजा कॉपी करें',copied:'कॉपी हो गया',share:'WhatsApp पर भेजें',again:'दूसरा संदेश जांचें',how:'जांच कैसे हुई, देखें',
 urgent:'पैसे भेज दिए या OTP बता दिया? अभी 1930 पर कॉल करें और शिकायत दर्ज करें।',call:'1930 पर कॉल करें',
 radar:'स्कैम रडार',radarSub:'इस ऐप ने अब तक जो लिंक, नंबर और UPI ID पकड़े हैं।',nothing:'अभी कुछ नहीं पकड़ा गया।',checks:'संदेश जांचे गए',
 foot:'ScamShield गलत भी हो सकता है। OTP या PIN कभी न बताएं, और ज़रूरी बात अपने बैंक के आधिकारिक ऐप में जांचें।',
 short:'पहले थोड़ा लंबा संदेश चिपकाएं।',net:'सर्वर से जुड़ नहीं पाए। कनेक्शन जांचकर फिर कोशिश करें।',checked:'जांचा गया',
 t:{extract_entities:'लिंक, नंबर और UPI ID निकाले',scan_patterns:'शब्दों को जाने-पहचाने स्कैम से मिलाया',check_url:'एक लिंक की जांच की',lookup_reports:'पुरानी रिपोर्ट देखीं'},
 age:'वेबसाइट की उम्र',days:'दिन',unknown:'पता नहीं',risk:'जोखिम स्कोर',links:'लिंक',phones:'फ़ोन नंबर',upis:'UPI ID',matches:'मिलान',prev:'पुरानी रिपोर्ट',raw:'कच्चा डेटा',guard:'सुरक्षा नियम',
 V:{scam:'स्कैम',likely_scam:'संभावित स्कैम',suspicious:'संदिग्ध',no_red_flags:'कोई साफ़ खतरा नहीं'},
 meter:{pressure:'दबाव',money:'पैसे की मांग',credentials:'गुप्त जानकारी',impersonation:'नकल',link:'लिंक/टेक्स्ट की चालें'},
 vlabel:{scam:'स्कैम',likely_scam:'संभावित स्कैम',suspicious:'संदिग्ध',no_red_flags:'कोई साफ़ खतरा नहीं दिखा'}}};
const EX=['Dear customer, your SBI account will be blocked today. Update KYC immediately: http://sbi-kyc-update.xyz',
 'Part time work from home! Earn Rs 5000 daily by completing simple tasks. Join our Telegram group now.',
 '482913 is your OTP for login. Do not share OTP with anyone. -Your Bank'];
const COLOR={scam:'#ff6b81',likely_scam:'#ff9a5c',suspicious:'#ffd166',no_red_flags:'#5be0a8'};
let lang='en',last=null,busyTimer=null;

function buildView(text,hs){
  const cp=Array.from(text),v=document.createDocumentFragment();let pos=0;
  (hs||[]).slice().sort((a,b)=>a.start-b.start).forEach(h=>{
    if(h.start<pos||h.end>cp.length||h.start>=h.end)return;
    if(h.start>pos)v.append(document.createTextNode(cp.slice(pos,h.start).join('')));
    const m=el('mark','m',cp.slice(h.start,h.end).join(''));m.title=h.label;v.append(m);pos=h.end});
  if(pos<cp.length)v.append(document.createTextNode(cp.slice(pos).join('')));
  return v}
function summarize(s,l){
  const r=s.result||{};
  if(s.name==='extract_entities')return [(r.urls||[]).length+' '+l.links+', '+(r.phones||[]).length+' '+l.phones+', '+(r.upi_ids||[]).length+' '+l.upis];
  if(s.name==='scan_patterns')return [(r.matches||[]).length+' '+l.matches+' ('+l.risk+' '+(r.score||0)+')'].concat((r.matches||[]).map(m=>'• '+((lang==='hi'&&m.why_hi)?m.why_hi:m.why)));
  if(s.name==='check_url'){const out=[(r.chain&&r.chain.length>1?r.chain.join(' → '):r.input||'')+'',l.age+': '+(r.domain_age_days==null?l.unknown:r.domain_age_days+' '+l.days)+', '+l.risk+' '+(r.score||0)];
    return out.concat(((lang==='hi'&&r.signals_hi&&r.signals_hi.length)?r.signals_hi:(r.signals||[])).map(x=>'• '+x))}
  if(s.name==='lookup_reports')return [((r.previously_flagged||[]).length)+' '+l.prev];
  return [r.error||'']}
function status(msg,err){const s=$('#status');s.textContent=msg||'';s.classList.toggle('err',!!err)}
function setBusy(on){
  const sl=$('#slip'),b=$('#go');sl.classList.toggle('busy',on);b.disabled=on;$('#t').readOnly=on;
  clearInterval(busyTimer);
  if(on){let i=0;const l=D[lang];b.textContent=l.busy[0]+'…';status(l.busy[0]+'…');
    busyTimer=setInterval(()=>{i=(i+1)%l.busy.length;status(l.busy[i]+'…');b.textContent=l.busy[i]+'…'},1400)}
  else{b.textContent=D[lang].check;status('')}}

function ui(){
  const l=D[lang];document.documentElement.lang=lang==='hi'?'hi':'en';
  $('#hero').textContent=l.hero;$('#sub').textContent=l.sub;$('#t').placeholder=l.ph;$('#t').setAttribute('aria-label',l.ph);
  $('#go').textContent=l.check;$('#paste').textContent=l.paste;$('#tryLbl').textContent=l.tryLbl;$('#priv').textContent=l.priv;
  $('#hRadar').textContent=l.radar;$('#radarSub').textContent=l.radarSub;$('#foot').textContent=l.foot;
  $('#en').setAttribute('aria-pressed',lang==='en');$('#hi').setAttribute('aria-pressed',lang==='hi');
  const ex=$('#ex');ex.replaceChildren();l.ex.forEach((n,i)=>{const b=el('button','chip',n);b.onclick=()=>{reset();$('#t').value=EX[i];count();$('#t').focus()};ex.append(b)});
  if(last)show(last,false);loadRadar()}
function count(){$('#count').textContent=$('#t').value.length.toLocaleString('en-IN')}
function reset(){last=null;$('#slip').classList.remove('done');$('#res').hidden=true;status('')}

function show(r,animate){
  last=r;const l=D[lang],sl=$('#slip');
  $('#view').replaceChildren(buildView(r.text||$('#t').value,r.highlights));
  const st=$('#stamp');st.className='stamp ink-'+r.verdict;$('#stampTxt').textContent=l.V[r.verdict];
  $('#stampDate').textContent=l.checked+' '+new Date().toLocaleDateString(lang==='hi'?'hi-IN':'en-IN');
  st.setAttribute('aria-label',l.vlabel[r.verdict]);sl.classList.add('done');
  if(animate){void st.offsetWidth;st.classList.add('slam')}
  const risky=r.verdict!=='no_red_flags';
  $('#explain').textContent=lang==='hi'?r.explanation_hi:r.explanation_en;
  $('#conf').textContent=r.verdict==='no_red_flags'?(lang==='hi'?'🔍 पुष्टि नहीं हुई: आधिकारिक स्रोत से जांचें':'🔍 Not verified: check with the official source'):l.conf+': '+r.confidence+'%';
  $('#urgent').hidden=!(r.verdict==='scam'||r.verdict==='likely_scam');$('#urgentTxt').textContent=l.urgent;$('#call').textContent=l.call;
  $('#hWarn').textContent=l.warn;$('#hTodo').textContent=l.todo;
  const w=$('#warn');w.replaceChildren();
  const flags=(lang==='hi'&&r.red_flags_hi&&r.red_flags_hi.length)?r.red_flags_hi:r.red_flags;
  if(flags.length)flags.forEach(f=>w.append(el('li',null,f)));else w.append(el('li','muted',l.none));
  w.classList.toggle('warn',flags.length>0);
  const good=(lang==='hi'&&r.good_signs_hi&&r.good_signs_hi.length)?r.good_signs_hi:(r.good_signs||[]);
  good.forEach(g=>w.append(el('li','ok','✓ '+g)));
  const mt=$('#meters');mt.replaceChildren();
  (r.meters||[]).forEach(m=>{const d=el('div','meter'+(m.pct>=60?' hot':''));d.append(l.meter[m.key]||m.key);
    const i=document.createElement('i'),b=document.createElement('b');b.style.width=m.pct+'%';i.append(b);d.append(i);mt.append(d)});
  const td=$('#todo');td.replaceChildren();(lang==='hi'?r.steps_hi:r.steps_en).forEach(s=>td.append(el('li',null,s)));
  $('#copy').textContent=l.copy;$('#share').textContent=l.share;$('#again').textContent=l.again;$('#how').textContent=l.how+' ('+r.trace.length+')';
  const tl=$('#tl');tl.replaceChildren();
  r.trace.forEach(s=>{const li=el('li',s.type==='tool'&&s.by==='guardrail'||s.type==='guardrail'?'g':'');
    if(s.type==='tool'){li.append(el('b',null,(l.t[s.name]||s.name)+(s.by==='guardrail'?' ('+l.guard+')':'')));
      summarize(s,l).forEach(x=>li.append(el('p',null,x)));
      const d=el('details'),sm=el('summary',null,l.raw);d.append(sm,el('pre',null,JSON.stringify(s.result,null,1).slice(0,1500)));li.append(d)}
    else{li.append(el('b',null,s.type==='guardrail'?l.guard:'Note'));li.append(el('p',null,s.text))}
    tl.append(li)});
  $('#res').hidden=false}

async function analyze(){
  const t=$('#t').value.trim(),l=D[lang];
  if(t.length<8){status(l.short,true);return}
  setBusy(true);
  try{const r=await fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:t,level:level})}),j=await r.json();
    setBusy(false);
    if(!r.ok){status(j.error||l.net,true);return}
    show(j,true);$('#res').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth',block:'nearest'})}
  catch(e){setBusy(false);status(l.net,true)}
  loadRadar()}
async function loadRadar(){
  try{const r=await (await fetch('/api/radar')).json(),l=D[lang],box=$('#radar');box.replaceChildren();
    box.append(el('p','muted',r.total+' '+(r.total===1&&l.check1?l.check1:l.checks)));
    if(!r.top.length)box.append(el('p','muted',l.nothing));
    const max=Math.max(1,...r.top.map(t=>t.count));
    r.top.forEach(t=>{const row=el('div','row');
      row.append(el('span','val',(t.kind==='domain'?'🌐 ':t.kind==='phone'?'📞 ':'💸 ')+t.value));
      const bar=el('div','bar'),fill=el('i');fill.style.width=Math.max(8,t.count/max*100)+'%';fill.style.background=COLOR[t.worst]||'#ffd166';bar.append(fill);row.append(bar);
      row.append(el('span','muted',t.count+'× '+l.vlabel[t.worst]));box.append(row)})}catch(e){}}

$('#go').onclick=analyze;
$('#t').addEventListener('input',count);
$('#t').addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key==='Enter')analyze()});
$('#paste').onclick=async()=>{try{const x=await navigator.clipboard.readText();if(x){reset();$('#t').value=x;count();$('#t').focus()}}catch(e){$('#t').focus()}};
$('#again').onclick=()=>{reset();$('#t').value='';count();window.scrollTo({top:0,behavior:'smooth'});$('#t').focus()};
$('#copy').onclick=async()=>{if(!last)return;const l=D[lang],txt=l.vlabel[last.verdict]+': '+(lang==='hi'?last.explanation_hi:last.explanation_en);
  try{await navigator.clipboard.writeText(txt);$('#copy').textContent=l.copied}catch(e){}};
$('#share').onclick=()=>{if(!last)return;const l=D[lang],txt=l.vlabel[last.verdict]+': '+(lang==='hi'?last.explanation_hi:last.explanation_en)+'\n\nScamShield';
  window.open('https://wa.me/?text='+encodeURIComponent(txt),'_blank','noopener')};
$('#en').onclick=()=>{lang='en';ui()};$('#hi').onclick=()=>{lang='hi';ui()};
ui();

function paintLevel(){document.querySelectorAll('[data-en]').forEach(e=>e.textContent=e.dataset[lang]);
  document.querySelectorAll('[data-l]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.l===level))}
document.querySelectorAll('[data-l]').forEach(b=>b.onclick=()=>{level=b.dataset.l;try{localStorage.setItem('level',level)}catch(e){}paintLevel();
  if($('#slip').classList.contains('done'))$('#go').click()});
$('#speak').onclick=()=>{if(!last||!window.speechSynthesis)return;
  if(speechSynthesis.speaking){speechSynthesis.cancel();return}
  const hi=lang==='hi',u=new SpeechSynthesisUtterance([hi?last.explanation_hi:last.explanation_en].concat(hi?last.steps_hi:last.steps_en).join(' '));
  u.lang=hi?'hi-IN':'en-IN';speechSynthesis.speak(u)};
$('#complaint').onclick=async e=>{if(!last)return;const n=last.entities,b=e.currentTarget;
  const t=['Subject: Complaint about a suspected online fraud message','',
  'I received the message below and want to report it.','Date and time received: [fill in]','Received from (number / app): [fill in]',
  'Money lost: [amount, or "none"]','Transaction ID and bank: [fill in if money was lost]','',
  'Links: '+(n.urls.join(', ')||'none'),'Phone numbers: '+(n.phones.join(', ')||'none'),'UPI IDs: '+(n.upi_ids.join(', ')||'none'),'',
  'Message:',last.text,'','Name: [your name]','Contact: [your number]'].join('\n');
  try{await navigator.clipboard.writeText(t);b.textContent='✓'}catch(x){b.textContent='✗'}
  setTimeout(paintLevel,1500)};
// Screenshot reader: the text is read inside the browser, so the picture is never uploaded.
const OCR_URL='https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js';
let reading=false;
async function readShot(file){
  if(!file||reading)return;reading=true;
  const say=(en,hi,bad)=>status(lang==='hi'?hi:en,bad);
  try{
    say('Reading the screenshot… the first time can take a minute.','स्क्रीनशॉट पढ़ा जा रहा है… पहली बार एक मिनट लग सकता है।');
    if(!window.Tesseract)await new Promise((ok,no)=>{const x=document.createElement('script');x.src=OCR_URL;x.onload=ok;x.onerror=()=>{x.remove();no()};document.head.append(x)});
    const r=await Tesseract.recognize(file,'eng+hin'),text=r.data.text.trim();
    if(!text){say('No text found. Try a clearer screenshot.','कोई टेक्स्ट नहीं मिला। साफ़ स्क्रीनशॉट आज़माएं।',true);return}
    reset();$('#t').value=text;count();
    say('Check that the text is correct, then press Check message.','टेक्स्ट सही है या नहीं देख लें, फिर जांच बटन दबाएं।');
  }catch(e){say('Could not read the screenshot. Check your internet, or type the message.','स्क्रीनशॉट नहीं पढ़ा जा सका। इंटरनेट जांचें या संदेश टाइप करें।',true)}
  finally{reading=false;$('#shot').value=''}
}
$('#shot').onchange=e=>readShot(e.target.files[0]);
$('#shotBtn').onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();$('#shot').click()}};
document.addEventListener('paste',e=>{const f=[...e.clipboardData.files].find(x=>x.type.startsWith('image/'));if(f){e.preventDefault();readShot(f)}});
['#en','#hi'].forEach(i=>$(i).addEventListener('click',paintLevel));
try{level=localStorage.getItem('level')||level}catch(e){}
paintLevel();
</script><details id="oq"><summary title="Ask Deep OQ" aria-label="Ask Deep OQ"><svg class="ico" viewBox="0 0 48 48" width="36" height="36" aria-hidden="true"><path fill="#fff" d="M10 8h28a6 6 0 0 1 6 6v17a6 6 0 0 1-6 6H22l-10 7v-7h-2a6 6 0 0 1-6-6V14a6 6 0 0 1 6-6z"/><path fill="#5b4be6" d="M24 12c1.6 6.4 4.1 8.9 10.5 10.5C28.1 24.1 25.6 26.6 24 33c-1.6-6.4-4.1-8.9-10.5-10.5C19.9 20.9 22.4 18.4 24 12z"/></svg><b class="ttl">✨ Ask Deep OQ ✕</b></summary>
<div id="oqa" aria-live="polite">Ask me about scams. Do not type OTPs or passwords.</div>
<input id="oqq" maxlength="600" placeholder="Is this call a scam?" aria-label="Question"><button id="oqb" class="ghost">Ask</button></details>
<style>#oq{position:fixed;right:14px;bottom:14px;z-index:20;max-width:min(330px,90vw);padding:10px 14px;border-radius:16px;background:#1f2a6e;color:#fff;box-shadow:0 12px 30px #0008}
#oq summary{cursor:pointer;font-weight:700}#oqa{max-height:40vh;overflow:auto;margin:10px 0;white-space:pre-wrap}#oqq{width:100%;box-sizing:border-box;padding:9px;border-radius:10px;border:0;margin-bottom:8px}
#oq summary{list-style:none}#oq summary::-webkit-details-marker{display:none}#oq .ico{display:none}
#oq:not([open]){width:64px;height:64px;padding:0;border-radius:50%;background:linear-gradient(135deg,#8b5cf6,#3b82f6);border:2px solid #ffffff66;box-shadow:0 10px 28px #6d5efc99}
#oq:not([open]) summary{height:64px;display:flex;align-items:center;justify-content:center}
#oq:not([open]) .ico{display:block}#oq:not([open]):hover{transform:scale(1.08)}#oq{transition:transform .15s}
#oq:not([open]) .ttl{display:none}
</style>
<script>
(()=>{const q=document.getElementById('oqq'),a=document.getElementById('oqa'),b=document.getElementById('oqb');
async function ask(){if(!q.value.trim()||b.disabled)return;b.disabled=true;a.textContent='…';
  try{const r=await fetch('/api/helper',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({q:q.value})});a.textContent=(await r.json()).a}
  catch(e){a.textContent='Could not reach the helper.'}b.disabled=false}
b.onclick=ask;q.onkeydown=e=>{if(e.key==='Enter')ask()}})();
</script>
<style>.quiz{margin:0 0 14px;padding:12px 18px;border:1px solid #6d5efc;border-radius:14px}.quiz summary{cursor:pointer;font-weight:700}#qm{font-size:1.1rem}</style>
<script>
(()=>{const Q=[
['Your electricity will be cut tonight. Call 98XXXXXX10 now.',1,'Threats, a deadline and a personal mobile number. Check your bill in the official app.'],
['482913 is your OTP for login. Do not share it with anyone.',0,'It only gives a code and warns you not to share it. If you did not request it, do not share it and check your account.'],
['Scan this QR code and enter your UPI PIN to receive Rs 2,000.',1,'You never need a UPI PIN to receive money.'],
['I am a police officer. You are under digital arrest. Stay on video call and pay.',1,'There is no digital arrest. Hang up and call 1930.'],
['Your order has been delivered. Thank you for shopping with us.',0,'It asks for no money, link or secret.'],
['Earn Rs 5,000 daily by liking videos. Pay Rs 500 to register.',1,'A job that asks you to pay first is a common trap.']];
let i=0,score=0,done=false;
const m=document.getElementById('qm'),r=document.getElementById('qr'),n=document.getElementById('qn'),btn=document.querySelectorAll('[data-a]');
const show=()=>{done=false;m.textContent=(i+1)+'/'+Q.length+': “'+Q[i][0]+'”';r.textContent='';n.hidden=true};
btn.forEach(b=>b.onclick=()=>{if(done)return;done=true;const ok=+b.dataset.a===Q[i][1];if(ok)score++;
  r.textContent=(ok?'✅ Right. ':'❌ Not quite. ')+Q[i][2]+(i===Q.length-1?' Your score: '+score+'/'+Q.length:'');
  n.textContent=i===Q.length-1?'Play again':'Next';n.hidden=false});
n.onclick=()=>{i=(i+1)%Q.length;if(!i)score=0;show()};
show()})();
</script>
<button id="inst" hidden><img src="/icon-192.png" alt="" width="22" height="22"><span><b>Install</b><small>ScamShield on your device</small></span><i aria-hidden="true">↓</i></button>
<style>#inst{position:fixed;left:14px;bottom:14px;z-index:20;display:flex;align-items:center;gap:7px;text-align:left;cursor:pointer;color:#fff;padding:5px 12px 5px 5px;border-radius:999px;border:1.5px solid transparent;background:linear-gradient(#17215c,#17215c) padding-box,linear-gradient(135deg,#a78bfa,#3b82f6,#22d3ee) border-box;box-shadow:0 12px 32px #6d5efc80;transition:transform .2s,box-shadow .2s}
#inst[hidden]{display:none}#inst:hover{transform:translateY(-3px);box-shadow:0 18px 40px #6d5efcb3}#inst:active{transform:scale(.97)}#inst:focus-visible{outline:3px solid #ffe04d;outline-offset:3px}
#inst img{border-radius:50%}#inst b{display:block;font-size:.82rem}#inst small,#inst i{display:none}body{padding-bottom:70px}</style>
<script>
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
(()=>{let p;const b=document.getElementById('inst');
addEventListener('beforeinstallprompt',e=>{e.preventDefault();p=e;b.hidden=false});
b.onclick=async()=>{if(!p)return;p.prompt();await p.userChoice;p=null;b.hidden=true};
addEventListener('appinstalled',()=>b.hidden=true)})();
</script>
<script>
(()=>{const b=document.getElementById('jira');if(!b)return;
fetch('/api/jira').then(r=>r.json()).then(j=>b.hidden=!j.on).catch(()=>{});
b.onclick=async()=>{if(!last)return;const code=window.prompt('Team passcode');if(!code)return;
  b.disabled=true;b.textContent='Creating…';
  try{const r=await fetch('/api/jira',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({passcode:code,text:last.text,verdict:last.verdict,signs:last.red_flags})});
    const j=await r.json();b.textContent=j.key?'✓ Created '+j.key:j.error}catch(e){b.textContent='Could not create the ticket'}
  setTimeout(()=>{b.textContent='🎫 Create Jira ticket';b.disabled=false},4000)}})();
</script>
</body></html>"""


# Optional visitor counter: set GOATCOUNTER to your GoatCounter code.
@app.after_request
def visitor_counter(resp):
    code = os.environ.get("GOATCOUNTER", "").strip()
    if code.replace("-", "").isalnum() and request.path == "/" and resp.mimetype == "text/html":
        tag = ('<script data-goatcounter="https://%s.goatcounter.com/count" async '
               'src="https://gc.zgo.at/count.js"></script></body>' % code)
        resp.set_data(resp.get_data(as_text=True).replace("</body>", tag, 1))
    return resp


@app.get("/")
def index():
    return HTML


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
