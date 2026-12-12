"""Text layer: unmasks tricks scammers use to dodge filters, and spots small spelling mistakes.

normalize(text) returns a Norm with:
  .text   cleaned lowercase text the rules should read
  .map    for every char of .text, the index of the char it came from in the ORIGINAL message
  .typos  [{"found": "acount", "meant": "account"}]  misspelled scam/bank words
  .tricks ["spaced letters", "look-alike letters", ...]  obfuscation that was undone
  .span(s, e) converts a range in .text back to a range in the original (for highlighting)
"""
import re
import unicodedata

# characters that look like Latin letters (Cyrillic / Greek / fullwidth are handled by NFKC)
HOMOGLYPH = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ԁ": "d", "ɡ": "g", "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ɪ": "i", "ᴋ": "k", "ʟ": "l", "ᴍ": "m",
    "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ʀ": "r", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "β": "b", "η": "n", "μ": "u",
    "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p",
    "Τ": "t", "Υ": "y", "Χ": "x", "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p",
    "С": "c", "Т": "t", "Х": "x", "І": "i", "Ѕ": "s", "Ј": "j", "ǀ": "l", "ӏ": "l",
}
LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i", "|": "l", "€": "e"}
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u180e", "\u200e", "\u200f"}

# words scam messages lean on. A near-miss spelling of one of these is a red flag in itself.
VOCAB = {
    "account", "verify", "verification", "blocked", "suspended", "deactivated", "expired", "update", "urgent",
    "immediately", "congratulations", "winner", "lottery", "prize", "refund", "cashback", "password", "customer",
    "bank", "banking", "security", "confirm", "kindly", "dear", "official", "service", "limited", "restricted",
    "transaction", "payment", "credited", "debited", "reward", "points", "claim", "arrest", "warrant", "police",
    "parcel", "courier", "delivery", "package", "income", "approved", "loan", "insurance", "investment", "profit",
    "withdraw", "wallet", "aadhaar", "aadhar", "electricity", "disconnected", "suspend", "activate", "validate",
    "login", "signin", "unusual", "unauthorized", "locked", "pending", "failed", "invalid", "resolve", "support",
    "helpline", "executive", "manager", "department", "notice", "legal", "penalty", "action", "within", "otherwise",
    "terminated", "closure", "statement", "alert", "card", "debit", "credit", "netbanking", "mobile", "number",
    "complete", "required", "mandatory", "avoid", "charges", "recharge", "subscription", "membership", "voucher",
    "offer", "exclusive", "guaranteed", "earn", "income", "salary", "commission", "bonus", "deposit", "transfer",
}
# real words that sit one letter away from a scam word. Never "correct" these (false-positive guard).
REAL_WORDS = set("""
accounts banks banker banked banner ranking ranked cards cared carded number numbers mobiles locked unlocked clocked
spending ending lending sending offers offed updated updates near fear bear gear hear year tear legal local total
refunds refined price prices prizes policy policies auction section notice noticed notices without winners winter
wonder point pointed joint paint rewards reword toward towards transfers credits confirms confirmed completed
completes supports supported services serviced claims claimed bonuses earns earned learn yearn barn darn warn worn
born corn horn torn alerts alerted avert other mother brother another either neither logins logon logout managed
manages message messages packages packed packet parcels party partly partial cover covers expires expiry expert
experts export exports express expressed except excerpt limit limits emitted omitted united invited invite invites
secured securely sure obscure assure assured ensure ensured insure insured debits deposits deposed supposed
verified verifies verifying verity every severe invest invests invested investor inverse invoice invoices voice
choice payments payer player paying payee layer prayer wallets walled pallet mallet ballet valet statements state
stated states status statue stature closures closer closed close closes closet enclosure usual usually annual
casual visual manual actual mutual deliver deliveries delivered deliberate liver river diver driver silver approve
approval approves improved improve prove proved fails faded filed tailed mailed nailed resolved revolve revolved
involve involved absolve dissolve course source resource resources recourse coarse recharged discharge discharged
charger charge charged chargers subscriptions prescription description inscription outcome become welcome overcome
officials officially office offices officer officers customers customs custom costumer customary insurances
assurance endurance restrict restricts restriction restrictive penalties penal terminate terminates terminal
terminals determined determine salaried slavery celery salad solar vouchers pouch vouch profits prophet profile
profiles commissions permission emission admission omission submission exclusively inclusive conclusive reclusive
guarantee guarantees guarantor guaranty granted grant grants memberships members member memory memories remember
helplines helping helper helped help helps executives execute executed executes execution executor departments
departure depart departed apartment kind kinds kindle kindness windy wind securities serenity severity sincerity
obscurity maturity purity transactions translation transition transmission authorized authorised authorize
authorise authority authorities activated activates activity activist motivate cultivate captivate validated
validates validity valid salute evaluate elevate relate disconnect disconnects connected connect connects
connection connector electric electrical electrician electrify elasticity withdrawn withdrew withdrawal withdraws
withhold withheld suspends suspense suspect suspects suspected suspicion verifications notification congratulate
lotteries pottery battery lotto immediate immediacy investments inventory investing networking arrests arrested
wrest crest arrears warrants warranty warranties warring warrior couriers carrier carriers courtier expiring
failure failing pending ended mended tended extended intended pretended suspended attended defended descended
""".split())


def _lev(a, b, cap=2):
    """Edit distance (insert, delete, replace, swap of neighbours), giving up above cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


_BY_LEN = {}
for _w in VOCAB:
    _BY_LEN.setdefault(len(_w), []).append(_w)


def fuzzy_fix(word):
    """Return the scam/bank word this misspelling was probably meant to be, or None."""
    w = word.lower()
    if len(w) < 5 or w in VOCAB or w in REAL_WORDS or not w.isascii() or not w.isalpha():
        return None
    if any(v.startswith(w) or w.startswith(v) for v in VOCAB if abs(len(v) - len(w)) <= 3 and min(len(v), len(w)) >= 4):
        return None
    cap = 1 if len(w) < 8 else 2
    best, best_d = None, cap + 1
    for L in range(len(w) - cap, len(w) + cap + 1):
        for cand in _BY_LEN.get(L, ()):
            if cand[0] != w[0] and cand[-1] != w[-1]:      # first or last letter should survive a typo
                continue
            d = _lev(w, cand, cap)
            if d < best_d:
                best, best_d = cand, d
    return best if best_d <= cap else None


BRANDS = {"sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "amazon", "flipkart", "irctc", "uidai", "aadhaar",
          "yono", "airtel", "jio", "myntra", "swiggy", "zomato", "netflix", "whatsapp", "telegram", "google", "paypal",
          "income", "tax", "epfo", "npci", "bsnl", "fedex", "dtdc", "bluedart", "delhivery"}


def _known(w):
    w = w.lower().strip()
    return w in VOCAB or w in REAL_WORDS or w in BRANDS or fuzzy_fix(w) is not None


class Norm:
    def __init__(self, text, idx, typos, tricks):
        self.text, self.map, self.typos, self.tricks = text, idx, typos, tricks

    def span(self, s, e):
        if not self.map:
            return s, e
        s = min(max(s, 0), len(self.map) - 1)
        e = min(max(e, s + 1), len(self.map))
        return self.map[s], self.map[e - 1] + 1


def _is_lat(ch):
    return ch.isascii() and ch.isalpha()


def normalize(text):
    tricks = set()
    out, idx = [], []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            tricks.add("hidden characters")
            continue
        if ch in HOMOGLYPH and ((i and _is_lat(text[i - 1])) or (i + 1 < len(text) and _is_lat(text[i + 1]))):
            out.append(HOMOGLYPH[ch]); idx.append(i); tricks.add("look-alike letters")
            continue
        n = unicodedata.normalize("NFKC", ch)
        if n != ch and n.isascii():
            tricks.add("fancy or full-width letters")
        for c in n:
            if unicodedata.category(c).startswith("M") and out and _is_lat(out[-1]):
                tricks.add("accent marks")
                continue
            out.append(c.lower()); idx.append(i)
    s = "".join(out)

    # fancy math/bold letters that NFKC did not fully flatten, e.g. 𝐛𝐥𝐨𝐜𝐤𝐞𝐝, already handled by NFKC above.

    # 1) collapse spaced-out letters:  b l o c k e d  /  b.l.o.c.k.e.d  /  U R  A c c o u n t  w i l l (double space = word break)
    out2, idx2 = [], []
    pat = re.compile(r"(?<![a-z0-9])[a-z0-9@$]([ .\-_*·•]{1,2}[a-z0-9@$]){3,}(?![a-z0-9])")
    pos = 0
    for m in pat.finditer(s):
        out2.append(s[pos:m.start()]); idx2 += idx[pos:m.start()]
        # split on 2+ separators (word breaks) using the raw match
        raw = m.group(0)
        parts, start = [], 0
        for g in re.finditer(r"[ .\-_*·•]{2}", raw):
            parts.append((start, g.start())); start = g.end()
        parts.append((start, len(raw)))
        pieces, ok = [], False
        for a, b in parts:
            w = [(LEET.get(c, c), idx[m.start() + a + k]) for k, c in enumerate(raw[a:b]) if c.isalnum() or c in "@$"]
            j = "".join(c for c, _ in w)
            ok = ok or (len(j) >= 5 and _known(j))
            pieces.append(w)
        if ok:
            for n_, w in enumerate(pieces):
                if n_:
                    out2.append(" "); idx2.append(w[0][1] if w else idx[m.start()])
                out2.append("".join(c for c, _ in w)); idx2 += [ix for _, ix in w]
            tricks.add("spaced-out letters")
        else:
            out2.append(raw); idx2 += idx[m.start():m.end()]
        pos = m.end()
    out2.append(s[pos:]); idx2 += idx[pos:]
    s, idx = "".join(out2), idx2

    # 2) leetspeak inside words:  bl0cked, acc0unt, p@ssword, verif1cation
    out3, idx3 = [], []
    for m in re.finditer(r"\S+", s):
        tok = m.group(0)
        letters = sum(c.isalpha() for c in tok)
        core = tok.strip(".,;:!?()[]{}\"'")
        looks_url = "/" in core or re.search(r"[a-z0-9-]\.[a-z]{2,}", core) or "@" in core and "." in core
        leet_n = sum(c in LEET for c in tok)
        # only decode when it is mostly letters with a few swapped-in symbols (so "10:30", "Rs.500", "₹5000" stay)
        if letters >= 3 and leet_n and not looks_url and not re.fullmatch(r"[\d,.:/-]+", core) and letters >= 2 * leet_n - 1 \
                and any(c.isalpha() for c in tok[:2] + tok[-2:]):
            new = "".join(LEET.get(c, c) if (c in LEET and c not in "!|") or (c in "!|" and 0 < k < len(tok) - 1) else c
                          for k, c in enumerate(tok))
            body = new.strip(".,;:!?()[]{}\"'*-")
            if new != tok and _known(body):
                tricks.add("numbers or symbols swapped for letters")
                tok = new
        out3.append(tok); idx3 += idx[m.start():m.end()]
        if m.end() < len(s):                                   # keep the whitespace that follows
            ws = re.match(r"\s*", s[m.end():]).group(0)
            out3.append(ws); idx3 += idx[m.end():m.end() + len(ws)]
    lead = re.match(r"\s*", s).group(0)
    s = lead + "".join(out3)
    idx = idx[:len(lead)] + idx3

    # 3) repeated letters used to break words:  blockkked, aaccount (only plain words, only if the result is a known word)
    out4, idx4, pos = [], [], 0
    for m in re.finditer(r"(?<![a-z0-9/@._-])[a-z]{5,}(?![a-z0-9/@_-])", s):
        w = m.group(0)
        if re.search(r"(.)\1\1", w):
            c = re.sub(r"(.)\1{2,}", r"\1", w)
            c2 = re.sub(r"(.)\1{2,}", r"\1\1", w)
            pick = next((x for x in (c, c2) if _known(x)), None)
            if pick:
                out4.append(s[pos:m.start()]); idx4 += idx[pos:m.start()]
                out4.append(pick); idx4 += [idx[m.start()]] * (len(pick) - 1) + [idx[m.end() - 1]]
                tricks.add("stretched letters")
                pos = m.end()
    out4.append(s[pos:]); idx4 += idx[pos:]
    s, idx = "".join(out4), idx4

    # 4) misspelled scam words -> the real word (kept in a separate field AND fixed in the text so rules can match)
    typos, out5, idx5, pos = [], [], [], 0
    for m in re.finditer(r"[a-z]{5,}", s):
        if m.start() and (s[m.start() - 1].isalnum() or s[m.start() - 1] in "/@.-_"):
            continue                                            # part of a link, email or UPI id
        if m.end() < len(s) and (s[m.end()].isalnum() or s[m.end()] in "/@.-_") and s[m.end():m.end() + 2] not in (". ", ".\n"):
            continue
        fix = fuzzy_fix(m.group(0))
        if fix:
            out5.append(s[pos:m.start()]); idx5 += idx[pos:m.start()]
            out5.append(fix)
            first, last = idx[m.start()], idx[m.end() - 1]
            span_ix = [first + round((last - first) * k / max(1, len(fix) - 1)) for k in range(len(fix))]
            idx5 += span_ix
            typos.append({"found": m.group(0), "meant": fix, "orig": [first, last + 1]})
            pos = m.end()
    out5.append(s[pos:]); idx5 += idx[pos:]
    s, idx = "".join(out5), idx5
    # brand look-alikes where a lowercase L stands in for a capital I
    for m in reversed(list(re.finditer(r"(?<![a-z0-9])(sbl|icicl|axls|kotak1|hdfc1)(?![a-z0-9])", s))):
        fixed = {"sbl": "sbi", "icicl": "icici", "axls": "axis"}.get(m.group(1))
        if fixed and len(fixed) == len(m.group(1)):
            s = s[:m.start()] + fixed + s[m.end():]
            tricks.add("brand name spelled with look-alike letters")
    return Norm(s, idx, typos, sorted(tricks))


# ------------------------------------------------------------------ shape of the message (small tells)
def style_tells(text):
    """Soft signals: scam messages are often sloppy. Returns [(weight, english, hindi)]."""
    t = []
    letters = [c for c in text if c.isalpha() and c.isascii()]
    if len(letters) >= 25 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        t.append((1, "written mostly in CAPITAL letters to shout", "ज़्यादातर बड़े अक्षरों (CAPITAL) में चिल्लाने के अंदाज़ में लिखा है"))
    if re.search(r"[!?]{3,}", text):
        t.append((1, "uses many exclamation or question marks", "बहुत सारे विस्मयादिबोधक चिह्न (!!!) इस्तेमाल किए गए हैं"))
    if re.search(r"\w ,|\w \.(?!\w)|\w ![^!]", text) and len(text) > 40:
        t.append((1, "odd spacing before punctuation, common in copy-pasted scam text", "विराम चिह्नों से पहले अजीब खाली जगह है"))
    for w in re.findall(r"[^\W\d_]{3,}", text):
        scripts = {("latin" if c.isascii() else unicodedata.name(c, "x").split()[0].lower()) for c in w if c.isalpha()}
        if len(scripts) > 1 and "latin" in scripts and scripts & {"cyrillic", "greek"}:
            t.append((2, "a word mixes letters from different alphabets, a trick to hide scam words",
                      "एक शब्द में अलग-अलग भाषाओं के अक्षर मिले हैं, जो स्कैम शब्द छिपाने की चाल है"))
            break
    return t
