"""
Phishing Email Analyzer
========================
Project 2 — SOC Analyst Portfolio
Author : Bassam Al Rashedi
GitHub : github.com/Bassam020

Analyzes raw email headers, extracts Indicators of Compromise (IOCs),
and produces an automated phishing risk score (0-100).

Usage
-----
1. Paste your raw email header into the HEADER variable below.
2. Run:  python phishing_analyzer.py
"""

import re
import base64
from datetime import datetime

# ─────────────────────────────────────────────────────────────────
#  PASTE YOUR RAW EMAIL HEADER HERE
# ─────────────────────────────────────────────────────────────────
HEADER = """
Delivered-To: victim@example.com
Received: from mail-lf1-f67.google.com (mail-lf1-f67.google.com [209.85.167.67])
        by mx.example.com with ESMTPS id a12si123456lfd.100.2024.01.15.08.23.41
        for <victim@example.com>
From: "PayPal Security" <security-noreply@paypa1-secure.com>
To: victim@example.com
Subject: =?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgaGFzIGJlZW4gbGltaXRlZA==?=
Date: Mon, 15 Jan 2024 08:23:39 -0800
Message-ID: <CABcDeFgHiJkLmN@mail.gmail.com>
X-Mailer: Microsoft Outlook 16.0
Authentication-Results: mx.example.com;
       dkim=fail (signature verification failed)
       spf=fail (sender IP is 209.85.167.67)
       dmarc=fail (p=REJECT)
Return-Path: <bounce@paypa1-secure.com>
X-Originating-IP: [185.220.101.45]
"""

# ─────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────────────────────────

# Known suspicious IP ranges (Tor exit nodes, bulletproof hosting, etc.)
SUSPICIOUS_IP_RANGES = [
    "185.220.101", "185.220.100", "199.87.154", "194.165.16",
    "23.129.64",   "171.25.193", "192.42.116",
]

# Brands commonly spoofed in phishing campaigns
# Maps brand keyword → legitimate domain(s)
BRAND_DOMAINS = {
    "paypal":    ["paypal.com"],
    "amazon":    ["amazon.com", "amazon.co.uk"],
    "apple":     ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com"],
    "google":    ["google.com", "gmail.com"],
    "netflix":   ["netflix.com"],
    "dhl":       ["dhl.com"],
    "fedex":     ["fedex.com"],
    "irs":       ["irs.gov"],
    "facebook":  ["facebook.com", "meta.com"],
    "instagram": ["instagram.com"],
    "bank":      [],   # generic — any "bank" in domain + not well-known = flag
}

# Social-engineering / urgency keywords (checked against decoded text)
URGENCY_KEYWORDS = [
    "urgent", "immediately", "verify", "suspended", "limited",
    "confirm", "unusual activity", "security alert", "action required",
    "click here", "update your", "expire", "unauthorized", "locked",
    "validate", "authenticate", "account", "password reset",
]


# ─────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────

def print_section(title):
    print("\n" + "═" * 60)
    print(f"  {title}")
    print("═" * 60)


def extract_field(header, field_name):
    pattern = rf"^{field_name}:\s*(.+)"
    m = re.search(pattern, header, re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else None


def extract_all_ips(text):
    raw = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text)
    # Filter out obvious non-IPs (e.g. version strings)
    valid = [ip for ip in raw if all(0 <= int(o) <= 255 for o in ip.split("."))]
    return list(dict.fromkeys(valid))  # deduplicate, preserve order


def extract_urls(text):
    return list(dict.fromkeys(
        re.findall(r"https?://[^\s\"<>\]]+|www\.[^\s\"<>\]]+", text, re.IGNORECASE)
    ))


def decode_subject(subject):
    """Decode RFC-2047 encoded words (Base64 or Quoted-Printable)."""
    if not subject:
        return subject, False

    # Base64 encoded words: =?charset?B?...?=
    b64_parts = re.findall(r"=\?[^?]+\?B\?([A-Za-z0-9+/=]+)\?=", subject, re.IGNORECASE)
    if b64_parts:
        try:
            decoded = base64.b64decode(b64_parts[0]).decode("utf-8")
            return decoded, True
        except Exception:
            pass

    # Quoted-Printable encoded words: =?charset?Q?...?=
    qp_parts = re.findall(r"=\?[^?]+\?Q\?([^?]+)\?=", subject, re.IGNORECASE)
    if qp_parts:
        decoded = qp_parts[0].replace("_", " ").replace("=", "")
        return decoded, True

    return subject, False


def check_auth_results(header):
    results = {}
    for proto in ["spf", "dkim", "dmarc"]:
        m = re.search(rf"{proto}=(\w+)", header, re.IGNORECASE)
        results[proto.upper()] = m.group(1).upper() if m else "NOT FOUND"
    return results


def detect_typosquatting(from_field):
    """
    Extract the sender domain and check whether it impersonates a known brand
    via typosquatting (character substitution, extra words, wrong TLD, etc.).
    """
    if not from_field:
        return None
    m = re.search(r"@([\w.\-]+)", from_field)
    if not m:
        return None
    domain = m.group(1).lower()

    for brand, legit_domains in BRAND_DOMAINS.items():
        if brand in domain:
            # If it exactly matches a known legitimate domain → clean
            if domain in legit_domains:
                continue
            # Otherwise flag as potential typosquatting
            return (
                f"Sender domain '{domain}' contains brand keyword '{brand}' "
                f"but is NOT a legitimate {brand} domain."
            )

    # Additional heuristic: digit substitution (e.g. paypa1, amaz0n)
    digit_sub = re.sub(r"[0-9]", lambda c: {
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s"
    }.get(c.group(), c.group()), domain)

    if digit_sub != domain:
        for brand in BRAND_DOMAINS:
            if brand in digit_sub:
                return (
                    f"Digit-substitution typosquatting detected: "
                    f"'{domain}' likely impersonates '{brand}' "
                    f"(decoded: '{digit_sub}')"
                )
    return None


def check_return_path_mismatch(header):
    def get_domain(field):
        if not field:
            return None
        m = re.search(r"@([\w.\-]+)", field)
        return m.group(1).lower() if m else None

    from_domain = get_domain(extract_field(header, "From"))
    rp_domain   = get_domain(extract_field(header, "Return-Path"))

    if from_domain and rp_domain and from_domain != rp_domain:
        return f"From domain ({from_domain}) ≠ Return-Path domain ({rp_domain})"
    return None


def flag_suspicious_ips(ips):
    hits = []
    for ip in ips:
        for prefix in SUSPICIOUS_IP_RANGES:
            if ip.startswith(prefix):
                hits.append(ip)
                break
    return hits


def find_urgency_keywords(text):
    lower = text.lower()
    return [kw for kw in URGENCY_KEYWORDS if kw in lower]


# ─────────────────────────────────────────────────────────────────
#  MAIN ANALYSIS ENGINE
# ─────────────────────────────────────────────────────────────────

def analyze(header):
    score    = 0
    findings = []
    iocs     = {"sender": None, "ips": [], "urls": [], "domains": []}

    print_section("PHISHING EMAIL ANALYZER — Bassam Al Rashedi")
    print(f"  Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # ── 1. Header fields ─────────────────────────────────────────
    print_section("1. HEADER FIELDS")
    raw_subject = extract_field(header, "Subject")
    decoded_subject, was_encoded = decode_subject(raw_subject)

    fields = {
        "From":             extract_field(header, "From"),
        "To":               extract_field(header, "To"),
        "Subject (raw)":    raw_subject,
        "Subject (decoded)":decoded_subject,
        "Date":             extract_field(header, "Date"),
        "Reply-To":         extract_field(header, "Reply-To"),
        "Return-Path":      extract_field(header, "Return-Path"),
        "X-Mailer":         extract_field(header, "X-Mailer"),
        "X-Originating-IP": extract_field(header, "X-Originating-IP"),
    }
    for k, v in fields.items():
        print(f"  {k:<24}: {v or '(not present)'}")

    iocs["sender"] = fields["From"]

    # ── 2. Authentication ─────────────────────────────────────────
    print_section("2. AUTHENTICATION  (SPF / DKIM / DMARC)")
    auth = check_auth_results(header)
    for proto, result in auth.items():
        icon = "✅" if result == "PASS" else "❌" if result in ("FAIL","SOFTFAIL") else "⚠️"
        print(f"  {icon}  {proto:<8}: {result}")
        if result in ("FAIL", "SOFTFAIL"):
            score += 25
            findings.append(f"{proto} check FAILED")

    # ── 3. IP addresses ───────────────────────────────────────────
    print_section("3. IP ADDRESSES FOUND")
    all_ips   = extract_all_ips(header)
    iocs["ips"] = all_ips
    for ip in all_ips:
        print(f"  • {ip}")

    sus_ips = flag_suspicious_ips(all_ips)
    for ip in sus_ips:
        print(f"    ⚠️  {ip} matches known Tor/bulletproof-hosting range")
        findings.append(f"Suspicious IP: {ip}")
        score += 20

    # ── 4. URLs ───────────────────────────────────────────────────
    print_section("4. URLs / LINKS FOUND")
    urls = extract_urls(header)
    iocs["urls"] = urls
    if urls:
        for url in urls:
            print(f"  • {url}")
            # Extract domain from URL for IOC list
            dm = re.search(r"https?://([^/\s]+)", url)
            if dm:
                iocs["domains"].append(dm.group(1))
    else:
        print("  (none found in header — may be in email body)")

    # ── 5. Sender domain / typosquatting ─────────────────────────
    print_section("5. SENDER DOMAIN ANALYSIS")
    typo = detect_typosquatting(fields["From"])
    if typo:
        print(f"  ⚠️  {typo}")
        findings.append(typo)
        score += 30
    else:
        print("  ✅  No typosquatting detected")

    rp = check_return_path_mismatch(header)
    if rp:
        print(f"  ⚠️  Return-Path mismatch: {rp}")
        findings.append(f"Return-Path mismatch: {rp}")
        score += 10

    # ── 6. Subject encoding ───────────────────────────────────────
    print_section("6. SUBJECT ANALYSIS")
    if was_encoded:
        print(f"  ⚠️  Subject was encoded (obfuscation technique)")
        print(f"      Raw     : {raw_subject}")
        print(f"      Decoded : {decoded_subject}")
        findings.append("Subject line encoded (Base64/QP) — obfuscation attempt")
        score += 10
    else:
        print(f"  ✅  Subject not encoded: {decoded_subject}")

    # ── 7. Social engineering / urgency ──────────────────────────
    print_section("7. SOCIAL ENGINEERING KEYWORDS")
    # Check both the raw header AND the decoded subject
    combined_text = header + " " + (decoded_subject or "")
    urgency = find_urgency_keywords(combined_text)
    if urgency:
        print(f"  ⚠️  Keywords found: {', '.join(urgency)}")
        findings.append(f"Urgency/manipulation keywords: {', '.join(urgency)}")
        score += min(len(urgency) * 3, 15)
    else:
        print("  ✅  No urgency keywords detected")

    # ── 8. IOC Summary ────────────────────────────────────────────
    print_section("8. IOC SUMMARY")
    sender_domain = None
    if iocs["sender"]:
        m = re.search(r"@([\w.\-]+)", iocs["sender"])
        if m:
            sender_domain = m.group(1)
            if sender_domain not in iocs["domains"]:
                iocs["domains"].append(sender_domain)

    print(f"  Sender     : {iocs['sender'] or 'N/A'}")
    print(f"  IPs        : {', '.join(iocs['ips']) or 'none'}")
    print(f"  URLs       : {', '.join(iocs['urls']) or 'none'}")
    print(f"  Domains    : {', '.join(iocs['domains']) or 'none'}")

    # ── 9. Findings list ──────────────────────────────────────────
    print_section("9. FINDINGS")
    if findings:
        for i, f in enumerate(findings, 1):
            print(f"  [{i}] {f}")
    else:
        print("  No significant findings.")

    # ── 10. Risk score ────────────────────────────────────────────
    score = min(score, 100)
    print_section("10. PHISHING RISK SCORE")

    if score >= 70:
        verdict = "🔴  HIGH RISK  — Likely Phishing"
        color   = "HIGH"
    elif score >= 40:
        verdict = "🟠  MEDIUM RISK — Suspicious"
        color   = "MEDIUM"
    else:
        verdict = "🟢  LOW RISK  — Appears Legitimate"
        color   = "LOW"

    filled = score // 5
    bar    = "█" * filled + "░" * (20 - filled)
    print(f"\n  Score  : {score}/100")
    print(f"  [{bar}]")
    print(f"\n  Verdict: {verdict}")

    print_section("11. RECOMMENDED NEXT STEPS")
    if color == "HIGH":
        steps = [
            "Block sender domain at the email gateway",
            "Search SIEM for other recipients of the same campaign",
            "Submit IPs & domains to VirusTotal / threat intel platform",
            "Notify affected users; reset credentials if links were clicked",
            "Preserve email as evidence before deletion",
        ]
    elif color == "MEDIUM":
        steps = [
            "Verify sender via an alternative communication channel",
            "Check IPs and domains against threat intel feeds",
            "Monitor for follow-up emails from the same sender/domain",
        ]
    else:
        steps = [
            "No immediate action required",
            "Continue standard monitoring",
        ]
    for i, s in enumerate(steps, 1):
        print(f"  {i}. {s}")

    print("\n" + "═" * 60 + "\n")


# ─────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    analyze(HEADER)
