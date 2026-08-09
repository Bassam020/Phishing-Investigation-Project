# Phishing Investigation — Email Header Analysis + Automated IOC Scoring

**Category:** Blue Team / SOC Analyst · Threat Analysis
**Skills demonstrated:** Email header analysis, IOC extraction, Python scripting, threat scoring, social-engineering detection
**Tools used:** Python 3, VS Code, public phishing datasets (PhishTank)

---

## 1. Objective

Investigate a real phishing email sample end to end — pull and parse the raw email headers, manually identify red flags, extract all Indicators of Compromise (IOCs), and build a Python tool that automates the entire analysis and produces a risk score.

This mirrors the day-to-day work of a **SOC Analyst / Threat Analyst** handling a suspected phishing ticket.

**Attack → Document → Assess → Mitigate**

---

## 2. Phishing Sample — Email Header

The sample used is a PayPal-impersonation phishing email, sourced from a public dataset. Key header fields:

| Field | Value |
|---|---|
| From | "PayPal Security" \<security-noreply@**paypa1**-secure.com\> |
| Subject (encoded) | `=?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgaGFzIGJlZW4gbGltaXRlZA==?=` |
| Subject (decoded) | **Urgent: Your account has been limited** |
| Return-Path | bounce@paypa1-secure.com |
| X-Originating-IP | 185.220.101.45 |
| SPF / DKIM / DMARC | ❌ FAIL / ❌ FAIL / ❌ FAIL |

---

## 3. Manual Analysis — Red Flags Identified

### 3.1 Authentication Failures (SPF / DKIM / DMARC)
All three email authentication protocols failed, which means the email was **not sent by PayPal's authorised mail servers**. A `dmarc=fail (p=REJECT)` result means PayPal's own policy instructs receivers to reject this email outright.

```
dkim=fail  (signature verification failed)
spf=fail   (sender IP not in PayPal's authorised range)
dmarc=fail (p=REJECT)
```

### 3.2 Typosquatting (Digit Substitution)
The sender domain uses the digit `1` in place of the letter `l` to impersonate PayPal:

```
Malicious : paypa1-secure.com   ← digit '1' instead of letter 'l'
Legitimate: paypal.com
```

This is a classic **typosquatting** technique designed to pass a quick visual check.

### 3.3 Suspicious Originating IP
```
X-Originating-IP: 185.220.101.45
```
This IP falls within a well-known **Tor exit-node / bulletproof-hosting range**, commonly used by threat actors to hide their true origin.

### 3.4 Obfuscated Subject Line (Base64 Encoding)
The subject was encoded in Base64 to evade keyword-based spam filters:

```
Raw     : =?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgaGFzIGJlZW4gbGltaXRlZA==?=
Decoded : Urgent: Your account has been limited
```

### 3.5 Social Engineering — Urgency Keywords
The decoded subject and body use classic urgency language designed to pressure the victim into acting without thinking:
- `urgent` · `limited` · `account`

### 3.6 Return-Path Domain Mismatch
```
From        : paypa1-secure.com
Return-Path : paypa1-secure.com   ← same here, but differs from paypal.com
```

---

## 4. IOC Summary

| IOC Type | Value |
|---|---|
| Sender domain | paypa1-secure.com |
| Originating IP | 185.220.101.45 |
| Mail relay IP | 209.85.167.67 |
| Decoded subject | Urgent: Your account has been limited |

---

## 5. Python Analyzer — phishing_analyzer.py

To automate and scale this analysis, I built a Python tool that:
- Parses any raw email header
- Checks SPF / DKIM / DMARC results
- Extracts all IPs and checks them against known suspicious ranges
- Detects typosquatting including digit-substitution (`paypa1` → `paypal`)
- Decodes Base64 / Quoted-Printable encoded subject lines
- Scans for urgency and social-engineering keywords across the full decoded text
- Produces a **phishing risk score (0–100)** with a clear verdict and recommended next steps

### How to run
```bash
# No external libraries required — uses Python standard library only
python phishing_analyzer.py
```

To analyse a different email, paste the raw header into the `HEADER` variable at the top of the script.

### Sample output

![Analyzer output — full run](images/01-analyzer-output-full.png)

### Score breakdown

| Check | Points |
|---|---|
| SPF FAIL | +25 |
| DKIM FAIL | +25 |
| DMARC FAIL | +25 |
| Suspicious IP (Tor range) | +20 |
| Typosquatting detected | +30 |
| Subject encoded (Base64) | +10 |
| Urgency keywords | +9 |
| **Total (capped at 100)** | **100 / 100** |

**Verdict: 🔴 HIGH RISK — Likely Phishing**

---

## 6. Findings & Recommendations

| Finding | Risk | Recommendation |
|---|---|---|
| SPF + DKIM + DMARC all fail | Critical | Block at email gateway; no legitimate PayPal email would fail all three |
| Typosquatting domain (paypa1-secure.com) | Critical | Add domain to blocklist; submit to registrar for takedown |
| Originating IP in Tor/bulletproof range | High | Block IP range at perimeter firewall; submit to threat intel feeds |
| Base64-encoded subject | High | Tune email gateway to decode and inspect encoded subjects before delivery |
| Urgency language | Medium | User awareness training — teach employees to pause before acting on "urgent" emails |

---

## 7. Skills Demonstrated

- Raw email header parsing and interpretation
- SPF / DKIM / DMARC email authentication analysis
- Typosquatting and domain-impersonation detection
- IOC extraction (IPs, domains, encoded artifacts)
- Python scripting for security automation (no external dependencies)
- Threat scoring methodology
- Security documentation and incident reporting

---

## 8. Repository Structure

```
Phishing-Investigation-Project/
├── README.md
├── files/
│   └── phishing_analyzer.py     ← the automated analysis tool
└── images/
    └── 01-analyzer-output-full.png   ← tool output screenshot
```
