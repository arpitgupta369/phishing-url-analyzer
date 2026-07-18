#!/usr/bin/env python3
"""
phishing-url-analyzer
---------------------
Score a URL for phishing risk (0-100) from lexical and structural features:
length, '@' trick, IP-as-host, punycode/IDN homoglyphs, suspicious TLDs, brand
keyword + lookalike (Levenshtein typosquat) against a bundled brand list, host
entropy, excessive subdomains, and known URL shorteners.

No network calls are made; scoring is purely static/lexical.
Educational, defensive, and authorised use only. Standard library only.

Author: Arpit Gupta
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Known-good registrable domains: suppress brand/entropy false positives.
ALLOWLIST = {
    "google.com", "microsoft.com", "apple.com", "amazon.com", "netflix.com",
    "github.com", "linkedin.com", "dropbox.com", "adobe.com",
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com",
    "irctc.co.in", "paytm.com", "phonepe.com",
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def load_list(name: str) -> list[str]:
    path = os.path.join(DATA, name)
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            v = line.strip()
            if v and not v.startswith("#"):
                out.append(v.lower())
    return out


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalise_url(raw: str) -> str:
    if "://" not in raw:
        return "http://" + raw
    return raw


def host_tokens(labels: list[str]) -> set[str]:
    """All host labels plus their hyphen-split sub-tokens."""
    toks: set[str] = set()
    for lab in labels[:-1] if len(labels) > 1 else labels:
        toks.add(lab)
        for part in lab.split("-"):
            if part:
                toks.add(part)
    return toks


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

def analyze(raw_url: str, brands, tlds, shorteners) -> dict:
    url = normalise_url(raw_url.strip())
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    netloc = parsed.netloc.lower()
    labels = host.split(".") if host else []
    tld = labels[-1] if labels else ""
    reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else host
    reg_domain3 = ".".join(labels[-3:]) if len(labels) >= 3 else reg_domain
    reasons: list[tuple[int, str]] = []

    # Trusted-domain fast path (allowlist + Indian government second-level TLDs).
    trusted_gov = host.endswith(".gov.in") or host.endswith(".nic.in")
    if reg_domain in ALLOWLIST or reg_domain3 in ALLOWLIST or trusted_gov:
        return {
            "url": raw_url.strip(), "host": host, "score": 0,
            "verdict": "LOW RISK",
            "reasons": [f"Host '{host}' matches a known-good domain "
                        f"allowlist ({'gov/nic.in' if trusted_gov else 'brand'})."],
        }

    brand_signal = False
    strong_signal = False

    # 1. Overall length
    if len(url) >= 75:
        reasons.append((10, f"Very long URL ({len(url)} chars) - common in "
                            f"obfuscated phishing links."))
    elif len(url) >= 45:
        reasons.append((5, f"Long URL ({len(url)} chars)."))

    # 2. '@' in the authority
    if "@" in netloc:
        reasons.append((20, "URL contains '@' before the host - the real "
                            "destination is what follows '@', a classic "
                            "deception."))
        strong_signal = True

    # 3. IP address as host
    if IPV4_RE.match(host):
        reasons.append((20, f"Host is a raw IP address ({host}) instead of a "
                            f"domain name."))
        strong_signal = True

    # 4. Punycode / IDN homoglyph
    if "xn--" in host:
        reasons.append((20, "Host uses punycode (xn--) - possible IDN "
                            "homoglyph lookalike of a real brand."))
        strong_signal = True
    if any(ord(ch) > 127 for ch in raw_url):
        reasons.append((15, "Host/URL contains non-ASCII characters - "
                            "possible homoglyph spoofing."))
        strong_signal = True

    # 5. Suspicious TLD
    if tld in tlds:
        reasons.append((12, f"Suspicious/abused TLD '.{tld}'."))
        strong_signal = True

    # 6. Known URL shortener
    if reg_domain in shorteners or host in shorteners:
        reasons.append((15, f"Known URL shortener ({reg_domain}) - hides the "
                            f"true destination."))
        strong_signal = True

    # 7. Excessive subdomains
    sub_count = max(0, len(labels) - 2)
    if sub_count >= 3:
        reasons.append((12, f"Excessive subdomains ({sub_count}) - brand names "
                            f"are often stuffed into subdomains."))
    elif sub_count == 2:
        reasons.append((5, "Multiple subdomains."))

    # 8. Host entropy
    dom_label = labels[-2] if len(labels) >= 2 else host
    ent = shannon_entropy(dom_label)
    if len(dom_label) >= 8 and ent >= 3.6:
        reasons.append((8, f"High-entropy domain label '{dom_label}' "
                           f"(entropy {ent:.2f}) - looks algorithmically "
                           f"generated."))

    tokens = host_tokens(labels)

    # 9. Brand keyword present but not the official domain
    for brand in brands:
        if brand in tokens and not reg_domain.startswith(brand):
            reasons.append((15, f"Brand keyword '{brand}' appears in a "
                                f"non-official host ({host})."))
            brand_signal = True
            break

    # 10. Lookalike / typosquat via edit distance
    best = None
    for tok in tokens:
        for brand in brands:
            if len(brand) < 4:
                continue
            d = levenshtein(tok, brand)
            if 1 <= d <= 2 and abs(len(tok) - len(brand)) <= 2:
                if best is None or d < best[0]:
                    best = (d, tok, brand)
    if best:
        d, tok, brand = best
        reasons.append((18, f"Domain token '{tok}' is a lookalike of brand "
                            f"'{brand}' (edit distance {d}) - likely "
                            f"typosquat."))
        brand_signal = True

    # 11. Digit-for-letter substitution
    if re.search(r"[a-z][0-9][a-z]", dom_label):
        reasons.append((6, "Digit-for-letter substitution in the domain "
                           "(e.g. o->0, l->1)."))

    # 12. Combo booster: brand impersonation + another phishing signal
    if brand_signal and strong_signal:
        reasons.append((15, "Brand impersonation combined with another "
                            "phishing signal (TLD/IP/@/punycode/shortener)."))

    score = min(100, sum(p for p, _ in reasons))
    if score >= 60:
        verdict = "HIGH RISK"
    elif score >= 30:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOW RISK"

    return {
        "url": raw_url.strip(),
        "host": host,
        "score": score,
        "verdict": verdict,
        "reasons": [r for _, r in reasons] or
                   ["No phishing heuristics triggered."],
    }


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def render(result: dict) -> str:
    bar = "#" * (result["score"] // 5)
    L = [
        f"URL     : {result['url']}",
        f"Host    : {result['host']}",
        f"Score   : {result['score']}/100  [{bar:<20}] {result['verdict']}",
        "Reasons :",
    ]
    for r in result["reasons"]:
        L.append(f"  - {r}")
    return "\n".join(L)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Phishing URL risk analyzer (educational, defensive use "
                    "only; performs no network requests)."
    )
    p.add_argument("url", nargs="?", help="URL to score")
    p.add_argument("--json", action="store_true", help="Emit JSON")
    p.add_argument("--demo", action="store_true",
                   help="Score the bundled sample URL set")
    args = p.parse_args(argv)

    brands = load_list("brands.txt")
    tlds = load_list("suspicious_tlds.txt")
    shorteners = load_list("shorteners.txt")

    if args.demo:
        results = []
        with open(os.path.join(DATA, "sample_urls.txt"), encoding="utf-8") as fh:
            urls = [l.strip() for l in fh
                    if l.strip() and not l.startswith("#")]
        for u in urls:
            results.append(analyze(u, brands, tlds, shorteners))
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            results.sort(key=lambda r: -r["score"])
            print("=" * 68)
            print("  PHISHING URL RISK ANALYSIS (bundled sample set)")
            print("=" * 68)
            for r in results:
                print(render(r))
                print("-" * 68)
        return 0

    if not args.url:
        p.error("provide a URL, or use --demo")
    result = analyze(args.url, brands, tlds, shorteners)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
