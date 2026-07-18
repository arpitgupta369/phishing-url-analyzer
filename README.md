# phishing-url-analyzer

**Score any URL for phishing risk (0-100) from lexical and structural signals — no network calls, fully offline.**

## Why this project

Malicious link analysis ran through several parts of my work: **CERT-In**
threat identification and takedowns, and the **MeitY Section 69A** committee,
where blocking decisions start with dissecting suspicious URLs and lookalike
domains that impersonate banks and government portals. Fetching a live phishing
page to judge it is risky and slow; most of the signal is already in the URL
string itself. This analyzer scores that signal statically — length tricks,
`@` deception, IP hosts, punycode homoglyphs, abused TLDs, typosquats of a
watched brand list, host entropy and shorteners — and explains every point it
assigns.

## Features

- **Purely lexical / structural** — makes **no network requests**, so it is
  safe to run on hostile URLs.
- **0-100 risk score** with LOW / SUSPICIOUS / HIGH RISK bands and an itemised
  reason for every contribution.
- Detects: excessive length, `@` in the authority, **IP-as-host**,
  **punycode/IDN homoglyphs** and non-ASCII hosts, **suspicious TLDs**,
  known **URL shorteners**, **excessive subdomains**, high **domain entropy**,
  **brand keywords** in non-official hosts, **lookalike typosquats**
  (Levenshtein distance against a bundled brand list), and digit-for-letter
  substitution.
- **Combo booster** — brand impersonation plus another signal escalates to HIGH
  RISK, mirroring how analysts weigh combined indicators.
- **Allowlist** of known-good domains plus `.gov.in` / `.nic.in` trust to keep
  false positives on legitimate Indian government/bank portals low.
- Editable data files (`brands.txt`, `suspicious_tlds.txt`, `shorteners.txt`)
  and JSON output.

## Tech stack

Python 3.9+ (standard library only: `urllib.parse`, `re`, `math`, `argparse`,
`json`).

## Installation

```bash
git clone https://github.com/arpitgupta369/phishing-url-analyzer.git
cd phishing-url-analyzer
# no third-party dependencies required
python phishing_analyzer.py --demo
```

## Usage

Score the bundled benign + phishing sample set:

```bash
python phishing_analyzer.py --demo
```

Score a single URL (quote it in the shell):

```bash
python phishing_analyzer.py "http://sbi.netbanking.verify-login.gq/update.php"
python phishing_analyzer.py "https://www.google.com" --json
```

Expected output:

```
URL     : http://sbi.netbanking.verify-login.gq/update.php
Host    : sbi.netbanking.verify-login.gq
Score   : 70/100  [##############      ] HIGH RISK
Reasons :
  - Long URL (48 chars).
  - Suspicious/abused TLD '.gq'.
  - Multiple subdomains.
  - Brand keyword 'netbanking' appears in a non-official host (...).
  - Brand impersonation combined with another phishing signal (...).

URL     : https://www.google.com/search?q=cert-in
Score   : 0/100  [                    ] LOW RISK
Reasons :
  - Host 'www.google.com' matches a known-good domain allowlist (brand).
```

## Project structure

```
phishing-url-analyzer/
├── phishing_analyzer.py       # feature extraction + scoring
├── data/
│   ├── brands.txt             # watched brands (keyword + lookalike)
│   ├── suspicious_tlds.txt    # abused TLDs
│   ├── shorteners.txt         # URL-shortener domains
│   └── sample_urls.txt        # benign + phishing demo set
├── README.md
├── LICENSE
└── .gitignore
```

## Tuning

Edit the files in `data/` to add brands, TLDs or shorteners relevant to your
environment. Scoring weights live at the top of each check in
`phishing_analyzer.py` and are easy to adjust.

## Disclaimer

This project is for **educational, defensive, and authorised use only**. The
score is a heuristic risk indicator, **not a verdict** — a low score is not a
guarantee of safety and a high score is not proof of malice. Do not visit,
fetch, or submit data to any URL you are analysing. The bundled sample URLs are
illustrative and fictional.

---

Built by **Arpit Gupta** — [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/) · [GitHub](https://github.com/arpitgupta369)
