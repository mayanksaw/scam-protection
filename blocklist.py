"""Load a public list of known phishing domains:  python blocklist.py [url-or-file]"""
import sys
import requests
import tools

DEFAULT = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"


def load(source=DEFAULT):
    if source.startswith("http"):
        r = requests.get(source, timeout=120)
        r.raise_for_status()
        body = r.text
    else:
        body = open(source, encoding="utf-8", errors="ignore").read()
    rows = set()
    for line in body.splitlines():
        parts = line.split("#")[0].split()
        if parts:
            d = parts[-1].lower().rstrip(".")
            if "." in d and "/" not in d:
                rows.add((d[4:] if d.startswith("www.") else d,))
    tools.init_db()
    c = tools._conn()
    with c:
        c.executemany("INSERT OR IGNORE INTO blocklist(domain) VALUES(?)", rows)
    c.close()
    return len(rows)


if __name__ == "__main__":
    print("Loaded", load(*sys.argv[1:2]), "known phishing domains")
