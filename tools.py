"""ScamShield tools: everything the agent can do. Free, no API keys needed except the LLM."""
import os
import re
import time
import socket
import hashlib
import ipaddress
import sqlite3
import requests
from datetime import datetime, timezone
from urllib.parse import urlsplit, urljoin

import textnorm

DB_PATH = os.environ.get("DB_PATH", "scamshield.db")
VERD = ["no_red_flags", "suspicious", "likely_scam", "scam"]
UA = {"User-Agent": "scamshield/1.0 (link safety check)"}


# ------------------------------------------------------------------ database (no message text is ever stored)
def _conn():
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    return c


def execute(sql, args=()):
    c = _conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid
    finally:
        c.close()


def query(sql, args=()):
    c = _conn()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def is_blocklisted(host):
    host = host[4:] if host.startswith("www.") else host
    try:
        return bool(query("SELECT 1 FROM blocklist WHERE domain=?", (host,)))
    except Exception:       # list not loaded
        return False


def init_db():
    execute("CREATE TABLE IF NOT EXISTS blocklist(domain TEXT PRIMARY KEY)")
    c = _conn()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS analyses(
            id INTEGER PRIMARY KEY, ts REAL, msg_hash TEXT, verdict TEXT, score INTEGER, mode TEXT);
        CREATE TABLE IF NOT EXISTS entities(
            kind TEXT, value TEXT, flagged_count INTEGER, worst TEXT, first_seen REAL, last_seen REAL,
            PRIMARY KEY(kind, value));
    """)
    c.commit()
    c.close()


# ------------------------------------------------------------------ entity extraction
URL_RE = re.compile(
    r"(?i)(?<![@\w.])((?:https?://|www\.)[^\s<>\"']+|(?:[a-z0-9-]+\.)+(?:com|in|co\.in|net|org|xyz|top|click|icu|vip|shop|live|buzz|cfd|sbs|link|ly|me|app|site|online|info|co|gov\.in|cc|ws|rest|cyou)\b(?:/[^\s<>\"']*)?)")
UPI_RE = re.compile(r"(?i)\b[a-z0-9._-]{2,}@[a-z]{2,}\b(?!\.[a-z])")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?([6-9]\d{9})(?!\d)")
AMOUNT_RE = re.compile(r"(?i)(?:₹|\brs\.?|\binr)\s?[\d,]+(?:\.\d+)?")


def extract_entities(text):
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?)\"'")
        if not u.lower().startswith("http"):
            u = "https://" + u if not u.lower().startswith("www.") else "https://" + u
        if u not in urls:
            urls.append(u)
    return {
        "urls": urls,
        "upi_ids": list(dict.fromkeys(m.group(0).lower() for m in UPI_RE.finditer(text))),
        "phones": list(dict.fromkeys(m.group(1) for m in PHONE_RE.finditer(text))),
        "amounts": list(dict.fromkeys(m.group(0) for m in AMOUNT_RE.finditer(text))),
    }


def url_spans(text):
    """Where each link sits in the text, with the same normalised form that check_url reports as 'input'."""
    out = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?)\"'")
        norm = u if u.lower().startswith("http") else "https://" + u
        out.append((m.start(1), m.start(1) + len(u), norm))
    return out


# ------------------------------------------------------------------ scam-pattern rules
_NEG = ("do not", "don't", "dont", "never", "not to", "mat ", "nahi")


def _not_negated(text, m):
    pre = text[max(0, m.start() - 18):m.start()].lower()
    return not any(n in pre for n in _NEG)


PATTERNS = [
    ("otp_request", 3, r"\b(share|send|tell|give|provide|reply|batao|bataiye|bhejo)\b[^.\n]{0,25}\b(otp|pin|cvv|password|passcode)\b",
     _not_negated, "asks you to share an OTP, PIN, CVV or password"),
    ("urgency", 1, r"\b(urgent(ly)?|immediately|right now|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|expires? (today|tonight|soon)|final (notice|warning)|turant|abhi|jaldi|fauran|aaj hi|act now|hurry|today only|don'?t miss)\b",
     None, "creates pressure to act fast"),
    ("account_threat", 2, r"\b(account|a/c|sim|card|number|connection|upi|wallet)\b[^.\n]{0,40}\b(block(ed)?|suspend(ed)?|deactivat(ed|e)|disconnect(ed)?|clos(ed|e)|freez(e|ing)|frozen)\b",
     None, "threatens to block or close your account"),
    ("kyc_update", 2, r"\bkyc\b[^.\n]{0,40}\b(update|expire[sd]?|pending|verify|verification|incomplete)\b|\b(update|complete|verify)\b[^.\n]{0,15}\bkyc\b",
     lambda t, m: not re.search(r"(do not|don't|dont|never)\b[^.\n]{0,15}\b(click|open)|\b(branch|in person|visit)\b", t, re.I),
     "asks you to update or verify KYC through a link"),
    ("prize", 3, r"\b(lottery|lucky draw|jackpot|kbc)\b|\byou (have )?won\b|congratulations[^.\n]{0,40}(won|prize|winner|selected)",
     None, "claims you won a prize or lottery"),
    ("advance_fee", 3, r"\b(processing|registration|clearance|customs|release|delivery|gst|insurance) (fee|charges?|amount)\b|\bpay\b[^.\n]{0,25}\bto (receive|claim|release|get)\b",
     None, "asks for a fee before you can receive money or goods"),
    ("job_task", 3, r"\b(part[- ]?time|work from home|wfh|online job|task[- ]based)\b[^.\n]{0,80}(earn|income|salary|daily|per day|commission|₹|\brs\.?|\binr)",
     None, "offers easy money for part-time or task jobs"),
    ("chat_app_recruit", 1, r"\b(join|contact|message|dm)\b[^.\n]{0,30}\b(telegram|whatsapp)\b[^.\n]{0,20}\b(group|channel|link|number)?\b|\b(telegram|whatsapp)\b[^.\n]{0,15}\b(group|channel)\b",
     None, "moves you to a Telegram or WhatsApp group"),
    ("authority_threat", 3, r"\b(cbi|ncb|ed|customs|police|narcotics|trai|cyber ?crime|income tax|court)\b[\s\S]{0,120}\b(arrest|warrant|case|illegal|drugs|parcel|fir|money laundering)\b|digital arrest",
     None, "pretends to be police or a government agency and threatens arrest"),
    ("remote_access", 4, r"\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid|screen ?share)\b",
     None, "asks you to install a remote-access app"),
    ("apk", 2, r"\.apk\b|install[^.\n]{0,25}\b(apk|app)\b", None, "asks you to install an app from a link"),
    ("collect_request", 3, r"\b(collect request|approve (the )?(request|payment)|enter (your )?upi pin (to|for) (receive|get|claim))\b",
     None, "tricks you into approving a payment while promising money"),
    ("bill_disconnect", 2, r"\b(electricity|power|bijli|gas|water)\b[^.\n]{0,40}\b(disconnect(ed|ion)?|cut|off)\b[^.\n]{0,30}\b(tonight|today|\d+ ?hours?)\b",
     None, "threatens to cut a utility tonight unless you pay or call"),
    ("refund_link", 2, r"\b(refund|cashback|reward( points?)?|gift)\b[^.\n]{0,40}\b(click|link|claim|redeem|expire[sd]?)\b",
     None, "offers a refund or reward if you click a link"),
    ("new_number", 2, r"\b(hi|hello)\b[^.\n]{0,15}\b(mom|dad|mum|mummy|papa|beta|bhai|sir)\b[^.\n]{0,40}\bnew (number|phone)\b",
     None, "'new number' message that usually leads to a money request"),
]
WHY_HI = {
    "otp_request": "OTP, PIN, CVV या पासवर्ड साझा करने को कहता है",
    "urgency": "जल्दबाज़ी में कुछ करने का दबाव बनाता है",
    "account_threat": "आपका खाता बंद या ब्लॉक करने की धमकी देता है",
    "kyc_update": "लिंक के ज़रिए KYC अपडेट या वेरिफाई करने को कहता है",
    "prize": "लॉटरी या इनाम जीतने का दावा करता है",
    "advance_fee": "पैसे या सामान पाने से पहले फ़ीस मांगता है",
    "job_task": "पार्ट-टाइम या टास्क वाले काम में आसान कमाई का लालच देता है",
    "chat_app_recruit": "आपको Telegram या WhatsApp ग्रुप में ले जाना चाहता है",
    "authority_threat": "पुलिस या सरकारी एजेंसी बनकर गिरफ़्तारी की धमकी देता है",
    "remote_access": "रिमोट-एक्सेस ऐप (जैसे AnyDesk) इंस्टॉल करने को कहता है",
    "apk": "लिंक से कोई ऐप इंस्टॉल करने को कहता है",
    "collect_request": "पैसे मिलने का लालच देकर पेमेंट मंज़ूर करवाना चाहता है",
    "bill_disconnect": "आज रात बिजली या सेवा कटने की धमकी देकर पैसे या कॉल मांगता है",
    "refund_link": "लिंक पर क्लिक करने पर रिफंड या इनाम का लालच देता है",
    "new_number": "'नया नंबर' बताकर आमतौर पर पैसे मांगने की शुरुआत करता है",
}

def _not_negated_after(text, m):
    post = text[m.end():m.end() + 18].lower()
    return not re.search(r"\b(mat|nahi|nahin|na)\b|न |मत|नहीं", post) and _not_negated(text, m)


def _no_secret_word(text, m):
    return not re.search(r"otp|pin|password|cvv", m.group(0), re.I)


PATTERNS += [
    ("fake_courier", 2, r"\b(parcel|package|courier|shipment|consignment)\b[^.\n]{0,60}\b(held|on hold|stuck|undelivered|delivery failed|address (is )?(incomplete|invalid|wrong)|incomplete address)\b|\b(update|confirm|verify)\b[^.\n]{0,20}\baddress\b[^.\n]{0,40}\b(delivery|parcel|package)\b",
     None, "fake courier or parcel problem asking you to update details"),
    ("challan", 2, r"\b(e-?challan|traffic (fine|challan)|challan)\b[^.\n]{0,60}\b(pay|unpaid|pending|overdue|court|link)\b",
     None, "fake traffic fine (e-challan) asking you to pay through a link"),
    ("sim_misuse", 3, r"\b(aadhaar|aadhar|sim|mobile number)\b[^.\n]{0,50}\b(misused|illegal|used in|involved in|money laundering|crime|fraud case)\b",
     None, "claims your Aadhaar or SIM was used in a crime"),
    ("card_limit", 2, r"\bcredit card\b[^.\n]{0,50}\blimit\b[^.\n]{0,40}\b(increase|upgrade|enhanced?|approved)\b",
     None, "offers a credit-limit increase, a common data-theft hook"),
    ("pan_update", 2, r"\bpan\b[^.\n]{0,30}\b(update|expire[sd]?|block(ed)?|invalid|verify|suspend(ed)?|deactivat\w+)\b",
     None, "says your PAN needs urgent update or will be blocked"),
    ("tax_refund", 2, r"\b(income tax|it dept|itr)\b[^.\n]{0,50}\brefund\b|\brefund\b[^.\n]{0,50}\b(income tax|itr)\b",
     None, "fake income-tax refund"),
    ("easy_loan", 2, r"\b(pre-?approved|instant|easy) (personal )?loan\b|\bloan\b[^.\n]{0,40}\b(without (cibil|documents|income proof)|no (cibil|documents))\b",
     None, "offers an instant loan with no checks"),
    ("guaranteed_returns", 3, r"\b(guaranteed|assured|sure ?shot|100%|double (your )?money)\b[^.\n]{0,40}\b(profit|returns?|income|money)\b",
     None, "promises guaranteed profit or returns"),
    ("trading_group", 2, r"\b(stock|share|trading|ipo|crypto|forex|bitcoin|usdt)\b[^.\n]{0,60}\b(tips?|signals?|vip group|premium group|mentor|guarantee)\b",
     None, "invites you to a stock or crypto tips group"),
    ("qr_receive", 4, r"\bscan\b[^.\n]{0,25}\b(qr|code)\b[^.\n]{0,50}\b(receive|get|claim|refund|payment|money)\b",
     None, "asks you to scan a QR code to receive money (QR codes only send money)"),
    ("army_seller", 2, r"\b(army|crpf|cisf|bsf|military|soldier)\b[^.\n]{0,60}\b(transfer(red)?|posted|canteen|sell|buy|deal)\b",
     None, "'army officer' selling or buying, a known marketplace scam"),
    ("sextortion", 3, r"\b(video call|nude|obscene|intimate)\b[^.\n]{0,60}\b(viral|leak|upload|post|record(ed|ing)?|send to (your )?(friends|contacts|family))\b",
     None, "threatens to leak a video or photos (sextortion)"),
    ("review_task", 3, r"\b(like|subscribe|rate|review|follow)\b[^.\n]{0,30}\b(youtube|google maps|instagram|video|product|hotel)\b[^.\n]{0,60}\b(earn|paid|payment|₹|rs\.?|reward)\b",
     None, "pays you to like, rate or review, a task-scam hook"),
    ("gift_card", 3, r"\b(gift cards?|google play (card|code)|itunes|amazon pay (card|voucher))\b[^.\n]{0,60}\b(buy|purchase|send|share|code|pin|scratch)\b",
     None, "asks you to buy or send gift-card codes"),
    ("care_mobile", 2, r"\b(customer (care|support)|helpline|toll[- ]?free)\b[^.\n]{0,40}\b(call|contact|dial)\b[^.\n]{0,20}\+?(91)?[\s-]?[6-9]\d{9}\b",
     None, "'customer care' that is an ordinary mobile number"),
    ("family_emergency", 3, r"\b(accident|arrested|hospital|emergency|kidnap(ped)?)\b[^.\n]{0,60}\b(send|transfer|pay|need)\b[^.\n]{0,30}\b(money|₹|rs\.?|amount|cash)\b|\b(send|transfer|pay|need)\b[^.\n]{0,30}(₹|\brs\.?|\binr|\bmoney)[^.\n]{0,40}\b(accident|arrested|hospital|emergency|kidnap(ped)?)\b",
     None, "fake emergency asking for money"),
    ("points_expire", 2, r"\b(reward|credit card|hdfc|sbi|icici|axis)\b[^.\n]{0,25}\bpoints?\b[^.\n]{0,50}\b(expire[sd]?|redeem|lapse)\b",
     None, "reward points 'expiring' to push you to a link"),
    ("fastag", 2, r"\bfast ?tag\b[^.\n]{0,50}\b(kyc|block(ed)?|deactivat\w+|suspend\w*|update)\b",
     None, "fake FASTag KYC or block notice"),
    ("pin_to_receive", 3, r"\bpin\b[^.\n]{0,30}\b(receive|get|credit)\b[^.\n]{0,15}\b(money|payment|amount)\b",
     None, "says you must enter your PIN to receive money (never true)"),
    ("sim_swap", 2, r"\b(sim (upgrade|swap)|e-?sim (activation|upgrade)|upgrade (your )?sim)\b",
     None, "SIM upgrade request, a common SIM-swap trick"),
    ("job_fee", 3, r"\b(joining|registration|training|security|laptop|id card|kit) (fee|deposit|charges?)\b",
     None, "asks for a fee or deposit for a job"),
    ("task_deposit", 3, r"\b(deposit|recharge|top[- ]?up)\b[^.\n]{0,40}\b(to )?(unlock|withdraw|complete (the )?task|get (your )?commission)\b",
     None, "asks you to deposit money to unlock task earnings"),
    ("video_call_hold", 2, r"\b(video call|skype|whatsapp video)\b[^.\n]{0,60}\b(stay|remain|do not disconnect|investigation|verification|statement)\b",
     None, "keeps you on a video call 'for investigation'"),
    ("secrecy", 2, r"\b(do not|don't|dont|never)\b[^.\n]{0,15}\b(tell|inform|disclose)\b[^.\n]{0,20}\b(anyone|family|friends|bank)\b|\bkeep (this )?(secret|confidential)\b",
     _no_secret_word, "tells you to keep it secret from family or the bank"),
    ("task_pay", 3, r"\b(earn|get paid|paid|income)\b[^.\n]{0,30}\b(per|each|every|for every) (task|video|review|like|rating|order)\b",
     None, "promises a fixed payment for each small online task"),
    ("hinglish_utility", 2, r"\b(bijli|electricity|light|connection|gas|paani|sim)\b[^.\n]{0,40}\b(kat|kata|katt?\s?jayega|band ho|disconnect\w*)\b",
     None, "threatens to cut your power, gas or SIM (Hinglish)"),
    # ---- Hinglish
    ("hinglish_block", 2, r"\b(aapka|aapke|apka|apke|aapki)\b[^.\n]{0,30}\b(account|khata|sim|card|number)\b[^.\n]{0,30}\b(band|bandh|block|suspend)\b",
     None, "threatens to block your account (Hinglish)"),
    ("hinglish_kyc", 2, r"\bkyc\b[^.\n]{0,40}\b(karein|karen|karo|kijiye|karwa|karna|pura|nahi)\b",
     None, "asks you to do KYC through a link (Hinglish)"),
    ("hinglish_click", 1, r"\blink\b[^.\n]{0,20}\b(par|pe|pr)\b[^.\n]{0,15}\bclick\b|\bclick\b[^.\n]{0,15}\b(karein|karo|kare)\b",
     None, "pushes you to click a link (Hinglish)"),
    ("hinglish_prize", 3, r"\b(aapne|aap ne)\b[^.\n]{0,25}\b(jeet(a|e)|jita|jeeta)\b",
     None, "says you have won something (Hinglish)"),
    ("hinglish_otp", 3, r"\b(otp|pin|password|cvv)\b[^.\n]{0,20}\b(bata(o|iye|ye|na)?|bhej(o|iye)|share kar(o|ein)|de ?(do|dijiye))\b",
     _not_negated_after, "asks for your OTP or PIN (Hinglish)"),
    ("hinglish_earn", 3, r"\b(ghar baithe|ghar se)\b[^.\n]{0,30}\b(kamao|kamayein|kamai|earn)\b|\b(roz|rozana)\b[^.\n]{0,15}\b(kamao|kamayein|kamai)\b",
     None, "promises easy earning from home (Hinglish)"),
    # ---- Hindi (Devanagari). No \b here: it misbehaves around vowel signs.
    ("hi_block", 2, r"(खाता|अकाउंट|सिम|कार्ड|नंबर)[^.\n]{0,30}(बंद|ब्लॉक|सस्पेंड|निलंबित)",
     None, "threatens to block your account (Hindi)"),
    ("hi_kyc", 2, r"(केवाईसी|केवाइसी|kyc)[^.\n]{0,30}(अपडेट|वेरिफाई|पूरा|एक्सपायर)",
     None, "asks you to update KYC (Hindi)"),
    ("hi_otp", 3, r"(ओटीपी|otp|पिन|पासवर्ड|सीवीवी)[^.\n]{0,20}(बताएं|बताइए|भेजें|शेयर|दें)",
     _not_negated_after, "asks for your OTP or PIN (Hindi)"),
    ("hi_prize", 3, r"(इनाम|लॉटरी|जैकपॉट)[^.\n]{0,30}(जीत|जीता|जीते)|(आपने|आप)[^.\n]{0,15}(जीता|जीते)",
     None, "says you have won a prize (Hindi)"),
    ("hi_arrest", 3, r"(पुलिस|सीबीआई|कस्टम|नारकोटिक्स|साइबर क्राइम|कोर्ट)[^.\n]{0,80}(गिरफ़्तार|गिरफ्तार|वारंट|ड्रग्स|पार्सल)|डिजिटल अरेस्ट",
     None, "pretends to be police and threatens arrest (Hindi)"),
    ("hi_urgent", 1, r"(तुरंत|फौरन|फ़ौरन|आज ही|24 घंटे)",
     None, "creates pressure to act fast (Hindi)"),
    ("hi_job", 3, r"(घर बैठे|वर्क फ्रॉम होम|पार्ट टाइम)[^.\n]{0,60}(कमाएं|कमाई|रोज़|रोज|₹|रुपये)",
     None, "promises easy earning from home (Hindi)"),
]
WHY_HI.update({
    "fake_courier": "पार्सल या कूरियर की झूठी समस्या बताकर जानकारी मांगता है",
    "challan": "नकली ई-चालान, लिंक से जुर्माना भरने को कहता है",
    "sim_misuse": "कहता है कि आपका आधार या सिम किसी अपराध में इस्तेमाल हुआ",
    "card_limit": "क्रेडिट लिमिट बढ़ाने का लालच, डेटा चुराने की आम चाल",
    "pan_update": "कहता है PAN अपडेट नहीं हुआ तो ब्लॉक हो जाएगा",
    "tax_refund": "नकली इनकम टैक्स रिफंड",
    "easy_loan": "बिना किसी जांच के तुरंत लोन का लालच",
    "guaranteed_returns": "पक्का मुनाफ़ा या गारंटी वाले रिटर्न का वादा करता है",
    "trading_group": "शेयर या क्रिप्टो टिप्स ग्रुप में बुलाता है",
    "qr_receive": "पैसे पाने के लिए QR स्कैन करने को कहता है (QR से सिर्फ़ पैसे कटते हैं)",
    "army_seller": "'आर्मी अफ़सर' बनकर खरीद-बिक्री की जानी-पहचानी ठगी",
    "sextortion": "वीडियो या फोटो वायरल करने की धमकी देता है (सेक्सटॉर्शन)",
    "review_task": "लाइक, रेटिंग या रिव्यू के बदले पैसे का लालच देता है",
    "gift_card": "गिफ़्ट कार्ड खरीदने या कोड भेजने को कहता है",
    "care_mobile": "'कस्टमर केयर' के नाम पर आम मोबाइल नंबर देता है",
    "family_emergency": "झूठी इमरजेंसी बताकर पैसे मांगता है",
    "points_expire": "रिवॉर्ड पॉइंट खत्म होने का डर दिखाकर लिंक पर भेजता है",
    "fastag": "नकली FASTag KYC या ब्लॉक का संदेश",
    "pin_to_receive": "पैसे पाने के लिए PIN डालने को कहता है (ऐसा कभी नहीं होता)",
    "sim_swap": "सिम अपग्रेड के नाम पर सिम-स्वैप की चाल",
    "job_fee": "नौकरी के लिए फ़ीस या डिपॉज़िट मांगता है",
    "task_deposit": "कमाई निकालने के लिए पहले पैसे जमा करने को कहता है",
    "video_call_hold": "'जांच' के नाम पर वीडियो कॉल पर बैठाए रखता है",
    "secrecy": "परिवार या बैंक से बात छिपाने को कहता है",
    "task_pay": "हर छोटे ऑनलाइन टास्क के बदले तय रकम का वादा करता है",
    "hinglish_utility": "बिजली, गैस या सिम काटने की धमकी देता है",
    "hinglish_block": "आपका खाता बंद करने की धमकी देता है",
    "hinglish_kyc": "लिंक से KYC करने को कहता है",
    "hinglish_click": "लिंक पर क्लिक करने का दबाव बनाता है",
    "hinglish_prize": "कहता है आपने कुछ जीता है",
    "hinglish_otp": "OTP या PIN मांगता है",
    "hinglish_earn": "घर बैठे आसान कमाई का वादा करता है",
    "hi_block": "आपका खाता बंद करने की धमकी देता है",
    "hi_kyc": "KYC अपडेट करने को कहता है",
    "hi_otp": "OTP या PIN मांगता है",
    "hi_prize": "इनाम जीतने का दावा करता है",
    "hi_arrest": "पुलिस बनकर गिरफ़्तारी की धमकी देता है",
    "hi_urgent": "जल्दबाज़ी का दबाव बनाता है",
    "hi_job": "घर बैठे आसान कमाई का वादा करता है",
    "obfuscation": "संदेश में शब्द छिपाने की चालें हैं (अक्षरों के बीच खाली जगह, नकली अक्षर वगैरह)",
    "typos": "ख़ास शब्दों की स्पेलिंग में गड़बड़ी है",
    "upi_name": "UPI ID का नाम 'सपोर्ट/रिफंड/KYC' जैसा है, जो आम लोग इस्तेमाल नहीं करते",
    "upi_handle": "UPI ID का अंत (handle) अनजाना है",
    "foreign_number": "विदेशी फ़ोन नंबर से संदेश या कॉल",
    "call_number": "धमकी के साथ किसी आम मोबाइल नंबर पर कॉल करने को कहता है",
})

PATTERNS += [
    ("small_fee", 3, r"\b(pay|send|deposit|transfer)\b[^.\n]{0,12}(₹|\brs\.?|\binr)\s?\d{1,2}(\.\d+)?\b[^.\n]{0,40}\b(redeliver|re-?deliver|release|verify|verification|activate|activation|confirm|reschedule|update)\b",
     None, "asks for a tiny fee (like Rs 5 or Rs 49) to 'release' something, a way to steal your card or UPI details"),
    ("free_gift", 2, r"\bfree\b[^.\n]{0,15}\b(recharge|data|iphone|laptop|gift|5g|wifi|mobile|smartphone|ration|gas cylinder|petrol)\b|\b(recharge|data|gift)\b[^.\n]{0,15}\bfor free\b",
     None, "offers something valuable for free"),
    ("chain_forward", 2, r"\bforward\b[^.\n]{0,25}\b(\d+|ten|five|twenty|all)\b[^.\n]{0,15}\b(contacts|friends|groups|people)\b|\bshare (this )?(with|to) \d+\b",
     None, "asks you to forward it to many contacts (a chain-message hoax)"),
    ("data_harvest", 3, r"\b(send|share|enter|provide|upload|submit|reply with|give)\b[^.\n]{0,25}\b(aadhaar|aadhar|pan (card|number)|card number|debit card|credit card|expiry|date of birth|dob|account number|selfie|photo ?id|id proof|mother'?s? maiden)\b",
     _not_negated, "asks for personal or card details (Aadhaar, PAN, card number, DOB)"),
    ("crypto_wallet", 3, r"\b0x[a-f0-9]{40}\b|\bbc1[a-z0-9]{25,60}\b|\bT[1-9A-HJ-NP-Za-km-z]{33}\b|\b(send|transfer|deposit)\b[^.\n]{0,25}\b(usdt|btc|bitcoin|eth|trx)\b",
     None, "asks you to send cryptocurrency"),
    ("govt_scheme", 2, r"\b(pm ?kisan|pradhan mantri|ayushman|ujjwala|mudra|scholarship|subsidy|ladli|yojana|ration card)\b[^.\n]{0,70}\b(apply|register|claim|apk|link|benefit|credited|approved|verify)\b",
     None, "uses a government scheme name to get you to click, install or share details"),
    ("wrong_transfer", 2, r"\b(sent|transferred|credited|paid)\b[^\n]{0,40}\b(by mistake|wrongly|wrong number|wrong account)\b[^\n]{0,40}\b(return|send back|refund|give back)\b|\b(return|send back)\b[^\n]{0,20}\b(my|the) money\b[^\n]{0,30}\b(by mistake|wrong)\b",
     None, "says money was sent to you 'by mistake' and asks for it back (a known trick)"),
    ("free_email_official", 2, r"\b(bank|police|customs|cbi|income tax|rbi|npci|kyc|government|govt|court|customer care)\b[\s\S]{0,200}[\w.+-]+@(gmail|yahoo|outlook|hotmail|proton(mail)?|rediffmail)\.(com|in|me)\b",
     None, "an 'official' body that writes from a free personal email address"),
    ("generic_greeting", 1, r"\bdear (customer|user|sir|madam|valued|account holder|member|client|winner|beneficiary)\b",
     None, "starts with a generic greeting instead of your name"),
    ("revert_phrase", 1, r"\b(kindly|do the needful|revert back|reply urgently|please do the needful)\b",
     None, "uses stiff phrases common in scam scripts"),
]
WHY_HI.update({
    "small_fee": "छोटी सी फ़ीस (जैसे 5 या 49 रुपये) मांगता है ताकि आपके कार्ड या UPI की जानकारी चुरा सके",
    "free_gift": "कोई कीमती चीज़ मुफ़्त देने का लालच देता है",
    "chain_forward": "कई लोगों को फ़ॉरवर्ड करने को कहता है (चेन मैसेज)",
    "data_harvest": "आधार, PAN, कार्ड नंबर या जन्मतिथि जैसी निजी जानकारी मांगता है",
    "crypto_wallet": "क्रिप्टो करेंसी भेजने को कहता है",
    "govt_scheme": "सरकारी योजना के नाम पर क्लिक, ऐप या जानकारी मांगता है",
    "wrong_transfer": "कहता है ग़लती से पैसे भेज दिए, वापस कर दें (जानी-पहचानी ठगी)",
    "free_email_official": "'आधिकारिक' संस्था होकर भी निजी ईमेल (gmail वगैरह) से लिखता है",
    "generic_greeting": "आपके नाम की जगह 'Dear customer' जैसा आम संबोधन है",
    "revert_phrase": "स्कैम स्क्रिप्ट में आने वाले रटे-रटाए शब्द इस्तेमाल करता है",
    "brand_link_mismatch": "संदेश एक कंपनी के नाम से है, पर लिंक उस कंपनी की आधिकारिक साइट का नहीं है",
    "open_redirect": "लिंक के अंदर एक और वेबसाइट का पता छिपा है",
})
# single-purpose detectors: each one looks for exactly one trick
EXTRA = [  # key, weight, category, regex, guard, English, Hindi
    ("call_forward", 4, "credentials", r"\*\*?(21|401|67|61|62)\*[\d ]{6,}#?", _not_negated,
     "it asks you to dial a code that forwards your calls to someone else", "यह ऐसा कोड डायल करने को कहता है जो आपकी कॉल किसी और को भेज देता है"),
    ("code_by_mistake", 4, "credentials", r"(sent|send).{0,40}(code|otp).{0,30}(by mistake|accidentally|wrongly)|(by mistake|accidentally).{0,30}(sent|send).{0,30}(code|otp)", None,
     "someone says they sent you a code by mistake and wants it back", "कोई कहता है कि गलती से आपको कोड भेज दिया और वापस मांगता है"),
    ("forward_sms", 3, "credentials", r"\b(forward|send) (this|the) (sms|message) to \+?\d{6,}", _not_negated,
     "it asks you to forward an SMS to a number", "यह किसी नंबर पर SMS फ़ॉरवर्ड करने को कहता है"),
    ("card_secrets", 4, "credentials", r"\b(share|send|enter|reply with|confirm|provide|tell)\b.{0,30}\b(cvv|card number|expiry date|atm pin)\b", _not_negated,
     "it asks for your card details or ATM PIN", "यह आपके कार्ड की जानकारी या ATM PIN मांगता है"),
    ("id_photo", 3, "credentials", r"\b(send|share|upload|whatsapp)\b.{0,30}\b(aadhaa?r|pan)\b.{0,20}\b(photo|copy|image|pic)", _not_negated,
     "it asks for a photo of your Aadhaar or PAN", "यह आपके आधार या PAN की फ़ोटो मांगता है"),
    ("test_payment", 3, "money", r"\b(pay|send|transfer)\b.{0,15}(rs\.?|₹|inr) ?(1|2|5|10)\b.{0,40}\b(verify|verification|activate|confirm)", _not_negated,
     "it asks for a tiny payment to verify or activate something", "यह जांच या चालू करने के नाम पर छोटी रकम मांगता है"),
    ("press_key", 2, "pressure", r"\bpress (1|9|one|nine)\b.{0,40}\b(officer|executive|agent|avoid|block|speak|connect)", None,
     "a recorded-call style order to press a key", "रिकॉर्डेड कॉल की तरह कोई बटन दबाने को कहा गया है"),
    ("not_you", 2, "credentials", r"\bif (this was|it was|it is)? ?not (you|done by you)\b.{0,30}\b(click|tap|visit)\b.{0,20}(http|www|link|here)", None,
     "a fake security alert pushing you to click a link", "नकली सुरक्षा अलर्ट जो लिंक पर क्लिक करवाना चाहता है"),
]
for _k, _w, _c, _rx, _g, _en, _hi in EXTRA:
    PATTERNS.append((_k, _w, _rx, _g, _en))
    WHY_HI[_k] = _hi

_COMPILED = [(k, w, re.compile(rx, re.I), g, why) for k, w, rx, g, why in PATTERNS]

KNOWN_UPI = {"ybl", "ibl", "axl", "okhdfcbank", "okicici", "oksbi", "okaxis", "paytm", "apl", "upi", "sbi", "icici", "hdfcbank",
             "axisbank", "kotak", "pnb", "boi", "cnrb", "unionbank", "idfcbank", "indus", "federal", "rbl", "yesbank", "fbl",
             "aubank", "airtel", "jio", "postbank", "ikwik", "freecharge", "gpay", "waaxis", "wahdfcbank", "waicici",
             "wasbi", "abfspay", "jupiteraxis", "slc", "fam", "naviaxis", "ptyes", "pthdfc", "ptaxis", "ptsbi", "cmsidfc",
             "dbs", "hsbc", "barodampay", "okbizaxis", "ezetap", "yapl", "ikwik", "tapicici", "tbyes", "payzapp"}
UPI_BAD_NAME = re.compile(r"(refund|kyc|support|care|helpdesk|help|claim|lottery|prize|police|govt|gov|official|reward|"
                          r"cashback|customer|service|verify|secure|bank|loan|job|income|offer)", re.I)


# wording rules that are weak on their own. A verified official link calms these (never the hard ones like OTP or fees).
SOFT = {"refund_link", "urgency", "points_expire", "card_limit", "chat_app_recruit", "hinglish_click", "hi_urgent",
        "free_gift", "generic_greeting", "revert_phrase", "easy_loan", "typos"}
CATEGORIES = {
    "pressure": {"urgency", "hi_urgent", "account_threat", "bill_disconnect", "authority_threat", "hi_arrest", "secrecy",
                 "video_call_hold", "hinglish_block", "hi_block", "hinglish_utility", "challan", "fastag", "call_number", "digital_arrest"},
    "money": {"advance_fee", "job_fee", "task_deposit", "gift_card", "small_fee", "crypto_wallet", "guaranteed_returns", "prize",
              "hinglish_prize", "hi_prize", "qr_receive", "easy_loan", "collect_request", "pin_to_receive", "family_emergency",
              "wrong_transfer", "task_pay", "review_task", "job_task", "hinglish_earn", "hi_job", "trading_group", "free_gift", "refund_link", "points_expire"},
    "credentials": {"otp_request", "hinglish_otp", "hi_otp", "data_harvest", "remote_access", "apk", "kyc_update", "hinglish_kyc",
                    "hi_kyc", "pan_update", "sim_swap", "card_limit", "tax_refund", "upi_name"},
    "impersonation": {"authority_threat", "hi_arrest", "brand_link_mismatch", "fake_courier", "challan", "tax_refund", "army_seller",
                      "new_number", "free_email_official", "care_mobile", "sim_misuse", "govt_scheme", "generic_greeting", "revert_phrase"},
}
for _k, _w, _c, *_ in EXTRA:
    CATEGORIES[_c].add(_k)
BRAND_CLAIM = {"sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "amazon", "flipkart", "irctc", "uidai", "epfo", "npci",
               "bsnl", "airtel", "jio", "myntra", "swiggy", "zomato", "yono", "netflix", "whatsapp", "pnb", "mobikwik", "bluedart", "delhivery", "dtdc", "fedex"}


def is_official(reg, brand=None):
    if reg.endswith(".gov.in") or reg.endswith(".nic.in"):
        return True
    return reg in OFFICIAL.get(brand, set()) if brand else any(reg in o for o in OFFICIAL.values())


def brand_link_mismatch(text, link_results):
    """Message says it is from brand X, but none of its links lead to X's known domains."""
    if not link_results:
        return None
    t = textnorm.normalize(text).text
    words = set(re.findall(r"[a-z]+", t))
    for brand in BRAND_CLAIM:
        if brand in words:
            domains = set()
            for r in link_results:
                for u in (r.get("chain") or [])[:1] + [r.get("final_url") or ""]:
                    h = urlsplit(u).hostname or ""
                    if h:
                        domains.add(registrable(h))
            if domains and not any(is_official(d, brand) or d.endswith(".gov.in") for d in domains):
                return brand
    return None


def meters(matches, url_score):
    by = {m["key"]: m["weight"] for m in matches}
    out = []
    for cat, keys in CATEGORIES.items():
        pts = sum(w for k, w in by.items() if k in keys)
        out.append({"key": cat, "pct": min(100, pts * 25)})
    extra = sum(w for k, w in by.items() if k in ("obfuscation", "typos"))
    out.append({"key": "link", "pct": min(100, (url_score + extra) * 20)})
    return out


def entity_signals(ents, text):
    out = []
    for u in ents.get("upi_ids", []):
        name, _, handle = u.partition("@")
        if UPI_BAD_NAME.search(name):
            out.append(("upi_name", 2, f"the UPI ID '{u}' has a name like support/refund/KYC that ordinary people do not use"))
            break
    for u in ents.get("upi_ids", []):
        if u.partition("@")[2] not in KNOWN_UPI:
            out.append(("upi_handle", 1, f"the UPI ID '{u}' ends in an unfamiliar handle"))
            break
    if re.search(r"(?<![\d])\+(?!91)\d{1,3}[\s-]?\d{6,}", text):
        out.append(("foreign_number", 1, "the message comes from or asks you to call a foreign number"))
    return out


def scan_patterns(text):
    n = textnorm.normalize(text)
    found, keys = [], set()

    def add(key, weight, why, span):
        if key in keys:
            return
        keys.add(key)
        found.append({"key": key, "weight": weight, "why": why, "why_hi": WHY_HI.get(key, why), "span": list(span)})

    for key, weight, rx, guard, why in _COMPILED:
        m, used = rx.search(n.text), "norm"
        if not m:
            m, used = rx.search(text), "orig"
        if m and (guard is None or guard(n.text if used == "norm" else text, m)):
            lo, hi = m.start(), min(m.end(), m.start() + 160)
            add(key, weight, why, n.span(lo, hi) if used == "norm" else (lo, hi))

    threats = {"account_threat", "bill_disconnect", "hinglish_block", "hi_block", "challan", "pan_update", "fastag",
               "sim_misuse", "authority_threat", "hi_arrest", "hinglish_utility", "hinglish_block", "kyc_update", "family_emergency"}
    cm = re.search(r"\b(call|contact|whatsapp|dial|ring)\b[^.\n]{0,20}?\+?(91)?[\s-]?[6-9]\d{9}\b", n.text)
    if cm and keys & threats:
        add("call_number", 2, "a threat combined with an order to call an ordinary mobile number", n.span(cm.start(), cm.end()))
    ents = extract_entities(text)
    for key, weight, why in entity_signals(ents, text):
        add(key, weight, why, _find_entity_span(text, key, ents))

    # disguised text: scammers use it to slip past filters. Genuine messages almost never do.
    hard = [t for t in n.tricks if t not in ("accent marks", "fancy or full-width letters")]
    if hard or any(t == "fancy or full-width letters" for t in n.tricks) and found:
        add("obfuscation", 2, "the text is disguised to dodge filters (" + ", ".join(n.tricks) + ")", (0, 0))
    # sloppy or shouty writing is only a hint, and only counts next to something else
    context = bool(found) or bool(ents["urls"]) or bool(ents["phones"])
    for w, en, hi in textnorm.style_tells(text):
        if context:
            add("style_" + str(len(keys)), w, en, (0, 0))
            found[-1]["why_hi"] = hi
    typos = n.typos
    if typos:
        lo, hi_ = typos[0]["orig"]
        shown = ", ".join(f"'{t['found']}' (meant '{t['meant']}')" for t in typos[:3])
        w = min(2, len(typos)) if context else 0
        if w:
            add("typos", w, "spelling mistakes in key words: " + shown, (lo, hi_))
    # drop empty spans so the highlighter never gets a zero-width range
    for f in found:
        if f["span"][1] <= f["span"][0]:
            f["span"] = None
    return {"matches": found, "score": sum(f["weight"] for f in found), "typos": typos, "tricks": n.tricks,
            "decoded": n.text if n.text != text.lower() else None}


def _find_entity_span(text, key, ents):
    for u in ents.get("upi_ids", []):
        i = text.lower().find(u)
        if i >= 0:
            return (i, i + len(u))
    return (0, 0)


# ------------------------------------------------------------------ safe link checking
SECOND = {"co", "com", "org", "gov", "net", "ac", "nic", "edu"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "t.ly",
              "ow.ly", "rebrand.ly", "tiny.cc", "bitly.com", "shorturl.asia", "s.id", "v.gd", "qr.net", "lnkd.in", "wa.me",
              "tr.ee", "cli.re", "urlz.fr", "clck.ru", "soo.gd", "han.gl", "l.ead.me", "linktr.ee"}
FREE_HOSTS = {"weebly.com", "wixsite.com", "blogspot.com", "github.io", "web.app", "firebaseapp.com", "netlify.app",
              "vercel.app", "pages.dev", "glitch.me", "000webhostapp.com", "sites.google.com", "forms.gle", "herokuapp.com",
              "wordpress.com", "carrd.co", "webflow.io", "framer.app", "godaddysites.com", "myshopify.com", "repl.co",
              "workers.dev", "onrender.com", "azurewebsites.net", "ngrok.io", "trycloudflare.com", "duckdns.org", "ddns.net"}
RISKY_WORDS = re.compile(r"(login|log-in|signin|verify|verification|secure|update|kyc|claim|reward|refund|bonus|wallet|confirm|"
                         r"unlock|suspend|helpdesk|customer-?care|support)")
TOKEN_ONLY = {"apple", "google", "uber", "jio", "vi", "citi", "gpay", "bhim", "income", "tax", "yono"}
BAD_TLDS = {"xyz", "top", "click", "icu", "vip", "shop", "live", "buzz", "cfd", "sbs", "rest", "cyou", "monster", "zip"}
# Partial list of well-known official domains. Used only to say "this imitates X but is not X's known site".
OFFICIAL = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com", "sbilife.co.in", "sbimf.com"},
    "hdfc": {"hdfcbank.com", "hdfcbk.io", "hdfc.com", "hdfclife.com", "hdfcsec.com", "hdfcergo.com", "hdfcfund.com"},
    "icici": {"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com", "icicipruamc.com"},
    "axis": {"axisbank.com", "axismf.com"}, "kotak": {"kotak.com", "kotakmf.com", "kotaklife.com"},
    "paytm": {"paytm.com", "paytmbank.com", "paytm.me"}, "phonepe": {"phonepe.com", "phon.pe"}, "gpay": {"google.com"},
    "amazon": {"amazon.in", "amazon.com", "amazon.co.in", "amazonaws.com", "amazon.jobs", "primevideo.com", "amzn.in", "amzn.to", "a.co"},
    "flipkart": {"flipkart.com", "fkrt.it"}, "irctc": {"irctc.co.in", "irctc.com"}, "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"}, "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in", "epfindia.com"}, "npci": {"npci.org.in"}, "bsnl": {"bsnl.co.in"},
    "airtel": {"airtel.in", "airtel.com"}, "jio": {"jio.com", "ril.com"}, "indiapost": {"indiapost.gov.in"},
    "fedex": {"fedex.com"}, "dtdc": {"dtdc.in", "dtdc.com"}, "myntra": {"myntra.com"},
    "swiggy": {"swiggy.com", "swiggy.in"}, "zomato": {"zomato.com"},
    "yono": {"sbi.co.in", "onlinesbi.sbi"}, "hdfcbank": {"hdfcbank.com"}, "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"}, "kotakbank": {"kotak.com"}, "sbibank": {"sbi.co.in", "onlinesbi.sbi"},
    "pnb": {"pnbindia.in", "pnb.co.in"}, "canarabank": {"canarabank.com"}, "bankofbaroda": {"bankofbaroda.in", "bankofbaroda.com"},
    "yesbank": {"yesbank.in"}, "idfcfirst": {"idfcfirstbank.com"}, "indusind": {"indusind.com"},
    "mobikwik": {"mobikwik.com"}, "freecharge": {"freecharge.in"}, "bhim": {"npci.org.in", "bhimupi.org.in"},
    "netflix": {"netflix.com"}, "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"}, "telegram": {"telegram.org", "t.me"},
    "instagram": {"instagram.com"}, "facebook": {"facebook.com", "fb.com"}, "google": {"google.com", "google.co.in", "goo.gl"},
    "microsoft": {"microsoft.com", "live.com", "office.com"}, "apple": {"apple.com", "icloud.com"}, "paypal": {"paypal.com"},
    "meesho": {"meesho.com"}, "nykaa": {"nykaa.com"}, "bluedart": {"bluedart.com"}, "delhivery": {"delhivery.com"},
    "uber": {"uber.com"}, "olacabs": {"olacabs.com"}, "lic": {"licindia.in"}, "licindia": {"licindia.in"},
    "digilocker": {"digilocker.gov.in"}, "myvi": {"myvi.in"}, "vodafone": {"vodafone.in", "myvi.in"},
}


def registrable(host):
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in SECOND:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_public_host(host):
    """SSRF protection: only ever connect to globally routable addresses."""
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    for info in infos:
        try:
            if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
                return False
        except ValueError:
            return False
    return True


def follow_redirects(url, max_hops=5):
    """Follow redirects by hand (headers only, never download a body), re-checking every hop."""
    chain, err = [url], None
    for _ in range(max_hops):
        p = urlsplit(chain[-1])
        if p.scheme not in ("http", "https") or not p.hostname:
            err = "not a normal web link"
            break
        if p.port not in (None, 80, 443):
            err = "blocked: unusual port"
            break
        if not _is_public_host(p.hostname):
            err = "blocked: address is not a public website"
            break
        try:
            with requests.get(chain[-1], allow_redirects=False, stream=True, timeout=6, headers=UA) as r:
                loc = r.headers.get("Location")
                if r.status_code in (301, 302, 303, 307, 308) and loc:
                    chain.append(urljoin(chain[-1], loc))
                    continue
        except Exception as e:
            err = "could not open the link (" + type(e).__name__ + ")"
        break
    else:
        err = "too many redirects"
    return chain, err


_AGE_CACHE = {}


def domain_age_days(reg):
    if not re.fullmatch(r"[a-z0-9.-]{3,100}", reg or ""):
        return None
    if reg in _AGE_CACHE:
        return _AGE_CACHE[reg]
    age = None
    try:
        r = requests.get("https://rdap.org/domain/" + reg, timeout=8, headers=UA)
        if r.status_code == 200:
            for e in r.json().get("events", []):
                if e.get("eventAction") == "registration":
                    d = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
                    age = max(0, (datetime.now(timezone.utc) - d).days)
    except Exception:
        age = None
    _AGE_CACHE[reg] = age
    return age


class Sig(str):
    """English text that also carries a Hindi version in .hi"""
    hi = ""


def _sig(en, hi):
    s = Sig(en)
    s.hi = hi
    return s


def url_signals(url, chain, age_days):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    reg = registrable(host)
    sig, score = [], 0

    def add(w, msg, hi=""):
        nonlocal score
        score += w
        sig.append(_sig(msg, hi or msg))

    if is_blocklisted(host) and not is_official(reg):
        add(6, "this website is on a public list of known phishing sites", "यह वेबसाइट ज्ञात फ़िशिंग साइटों की सार्वजनिक सूची में है")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        add(2, "the link uses a raw IP address instead of a name", "लिंक में नाम की जगह सीधा IP पता है")
    if p.scheme == "http":
        add(1, "the site is not using HTTPS", "वेबसाइट HTTPS इस्तेमाल नहीं कर रही")
    if "xn--" in host:
        add(2, "the domain uses look-alike (punycode) characters", "डोमेन में मिलते-जुलते नकली अक्षर हैं")
    if "@" in (p.netloc or ""):
        add(2, "the link hides its real destination using @", "लिंक @ के पीछे असली पता छिपाता है")
    if host.rsplit(".", 1)[-1] in BAD_TLDS:
        add(1, "the domain ends in a cheap, commonly abused ending (." + host.rsplit(".", 1)[-1] + ")",
            "डोमेन का अंत (." + host.rsplit(".", 1)[-1] + ") सस्ता है और अक्सर ग़लत इस्तेमाल होता है")
    if host.count("-") >= 2 or host.count(".") >= 4:
        add(1, "the domain name is unusually long or hyphen-heavy", "डोमेन का नाम असामान्य रूप से लंबा या हाइफ़न वाला है")
    if len(chain) > 1 and registrable(urlsplit(chain[0]).hostname or "") in SHORTENERS:
        add(1, "the link was hidden behind a URL shortener", "लिंक को URL शॉर्टनर के पीछे छिपाया गया था")
    on_free = next((fh for fh in FREE_HOSTS if host == fh or host.endswith("." + fh)), None)
    if on_free:
        add(2, f"the page is on a free website host ({on_free}) rather than a company's own domain",
            f"पेज किसी कंपनी के अपने डोमेन पर नहीं, मुफ़्त होस्टिंग ({on_free}) पर है")
    if p.path.lower().endswith(".apk") or ".apk?" in (p.path + "?" + p.query).lower():
        add(3, "the link downloads an Android app file (.apk) outside the Play Store", "लिंक प्ले स्टोर के बाहर से ऐप फ़ाइल (.apk) डाउनलोड कराता है")
    if re.search(r"(https?(://|%3a%2f%2f|%3a//))", (p.query + p.fragment), re.I):
        add(2, "the link has another web address hidden inside it (a redirect trick)", "लिंक के अंदर एक और वेबसाइट का पता छिपा है")
    if p.port not in (None, 80, 443):
        add(1, "the link uses an unusual port number", "लिंक में असामान्य पोर्ट नंबर है")
    if len(p.geturl()) > 120:
        add(1, "the link is very long, which is often used to hide the real destination", "लिंक बहुत लंबा है, जो असली पता छिपाने के लिए होता है")
    official_any = any(reg in o for o in OFFICIAL.values())
    if not (host.endswith(".gov.in") or host.endswith(".nic.in")) and not official_any:
        tokens = [t for t in re.split(r"[.\-_\d]+", host) if t]
        leet_host = "".join(textnorm.LEET.get(c, c) if c in "013457@$" else c for c in host)
        tokens_leet = [t for t in re.split(r"[.\-_]+", leet_host) if t]
        hit = None
        for brand, official in OFFICIAL.items():
            if reg in official:
                continue
            exact = brand in tokens or (len(brand) >= 5 and brand not in TOKEN_ONLY and brand in host)
            fuzzy = len(brand) >= 5 and any(t != brand and abs(len(t) - len(brand)) <= 1 and textnorm._lev(t, brand, 1) == 1
                                            for t in tokens + tokens_leet) \
                or (len(brand) >= 4 and brand in tokens_leet and brand not in tokens)
            if exact or fuzzy:
                hit = (brand, "imitates" if exact else "looks like a misspelling of")
                break
        if hit:
            brand, verb = hit
            add(3, f"the domain {verb} '{brand}' but is not a known official {brand} site (partial list, verify)",
                f"डोमेन '{brand}' की नकल करता है, पर {brand} की जानी-पहचानी आधिकारिक साइट नहीं है (सूची अधूरी, खुद जांचें)")
        elif any(b in (p.path or "").lower() for b in OFFICIAL if len(b) >= 4 and b not in TOKEN_ONLY):
            add(1, "a bank or brand name appears in the link's path but the site itself is unrelated",
                "बैंक या ब्रांड का नाम लिंक के रास्ते में है, पर साइट उससे जुड़ी नहीं है")
        if RISKY_WORDS.search(host):
            add(1, "the domain name contains words like login, verify, update or secure", "डोमेन के नाम में login, verify, update या secure जैसे शब्द हैं")
        elif RISKY_WORDS.search(p.path.lower()) and not on_free:
            add(1, "the link path asks you to log in, verify or claim something", "लिंक का रास्ता लॉगिन, वेरिफाई या क्लेम करने को कहता है")
    if age_days is not None:
        if age_days < 30:
            add(2, f"the website was registered only {age_days} days ago", f"वेबसाइट सिर्फ़ {age_days} दिन पहले बनी है")
        elif age_days < 180:
            add(1, f"the website is quite new ({age_days} days old)", f"वेबसाइट काफ़ी नई है ({age_days} दिन पुरानी)")
    return sig, score


def check_url(url, ctx=None):
    url = str(url).strip()
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    chain, err = follow_redirects(url)
    final = chain[-1]
    reg = registrable(urlsplit(final).hostname or "")
    age = domain_age_days(reg)
    sig, score = url_signals(final, chain, age)
    if len(chain) > 1:  # the first hop can be the dangerous one too
        s0, sc0 = url_signals(chain[0], [chain[0]], None)
        sig += [x for x in s0 if x not in sig]
        score = max(score, sc0)
    return {"input": url, "chain": chain, "final_url": final, "domain": reg, "domain_age_days": age,
            "signals": [str(x) for x in sig], "signals_hi": [x.hi for x in sig], "score": score, "note": err}


# ------------------------------------------------------------------ memory: what other checks have flagged
def _keys(ents):
    out = [("domain", registrable(urlsplit(u).hostname or "")) for u in ents.get("urls", [])]
    out += [("phone", p) for p in ents.get("phones", [])] + [("upi", u) for u in ents.get("upi_ids", [])]
    return [(k, v) for k, v in out if v]


def lookup_reports(ctx):
    res = []
    for kind, value in _keys(ctx["entities"]):
        r = query("SELECT flagged_count, worst FROM entities WHERE kind=? AND value=?", (kind, value))
        if r:
            res.append({"kind": kind, "value": value, "times_flagged": r[0]["flagged_count"], "worst_verdict": r[0]["worst"]})
    return {"previously_flagged": res}


def record_entities(ents, verdict):
    if VERD.index(verdict) < VERD.index("suspicious"):
        return
    now = time.time()
    for kind, value in _keys(ents):
        r = query("SELECT worst FROM entities WHERE kind=? AND value=?", (kind, value))
        if r:
            worst = max([r[0]["worst"], verdict], key=VERD.index)
            execute("UPDATE entities SET flagged_count=flagged_count+1, worst=?, last_seen=? WHERE kind=? AND value=?",
                    (worst, now, kind, value))
        else:
            execute("INSERT INTO entities(kind,value,flagged_count,worst,first_seen,last_seen) VALUES(?,?,?,?,?,?)",
                    (kind, value, 1, verdict, now, now))


def _mask(kind, value):
    if kind == "domain":
        return value.replace(".", "[.]")
    if kind == "phone":
        return value[:2] + "xxxxxx" + value[-2:]
    return value[:2] + "***@" + value.split("@")[-1]


def radar():
    top = query("SELECT kind, value, flagged_count, worst FROM entities ORDER BY flagged_count DESC, last_seen DESC LIMIT 8")
    by = {r["verdict"]: r["n"] for r in query("SELECT verdict, COUNT(*) n FROM analyses GROUP BY verdict")}
    return {"total": sum(by.values()), "by_verdict": by,
            "top": [{"kind": t["kind"], "value": _mask(t["kind"], t["value"]), "count": t["flagged_count"], "worst": t["worst"]} for t in top]}


def msg_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# ------------------------------------------------------------------ tool registry for the LLM
TOOLS = [
    {"type": "function", "function": {"name": "extract_entities",
     "description": "Pull links, phone numbers, UPI IDs and money amounts out of the message.",
     "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "scan_patterns",
     "description": "Check the message against known Indian scam patterns (KYC, OTP, prize, job, digital arrest, etc.).",
     "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "check_url",
     "description": "Safely follow a link's redirects and check the domain's age and look-alike signals. Never opens the page.",
     "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
    {"type": "function", "function": {"name": "lookup_reports",
     "description": "See whether this domain, phone number or UPI ID was flagged by earlier checks.",
     "parameters": {"type": "object", "properties": {}}}},
]


def run_tool(name, args, ctx):
    """Never raises: errors come back as {"error": ...} so the agent can adapt."""
    try:
        if name == "extract_entities":
            return ctx["entities"]
        if name == "scan_patterns":
            return scan_patterns(ctx["text"])
        if name == "check_url":
            return check_url(args.get("url", ""), ctx)
        if name == "lookup_reports":
            return lookup_reports(ctx)
        return {"error": "unknown tool " + str(name)}
    except Exception as e:
        return {"error": repr(e)[:200]}
