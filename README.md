<div align="center">

# Email Risk Analyzer

**A transparent, rule-based Python CLI tool that detects phishing indicators, explains every risk score, and teaches email security fundamentals.**

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Phishing%20Detection-0A66C2?style=for-the-badge&logo=hackthebox&logoColor=white)](#-how-the-detection-system-works)
[![Engine](https://img.shields.io/badge/Detection-Rule--Based%20(Non--ML)-2EA44F?style=for-the-badge)](#-risk-scoring-methodology)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-555555?style=for-the-badge)](#-installation-instructions)
[![Data](https://img.shields.io/badge/Sample%20Data-100%25%20Fictional-F59E0B?style=for-the-badge)](#-cybersecurity-disclaimer)
[![Tests](https://img.shields.io/badge/Unit%20Tests-14%20Passing-brightgreen?style=for-the-badge)](#-automated-testing)

[Project Overview](#-1-project-overview) • [Detection Rules](#-9-how-the-detection-system-works) • [Results Table](#-13-results-table-for-all-10-emails) • [How to Run](#-8-how-to-run-the-project) • [Testing](#-16-automated-testing) • [Author](#-20-author-information-and-github-links)

</div>

---

> **Academic & Educational Note:** Email Risk Analyzer is a **rule-based cybersecurity learning project** built solely with Python's standard library. It is **not** a machine-learning model, does **not** guarantee phishing detection, and contains **only fictional sample data**.

---

## 🔍 1. Project Overview

**Email Risk Analyzer** is a beginner-friendly, zero-dependency Python terminal application designed to help students and security learners understand how suspicious emails are evaluated in practice.

Given a CSV file of sample emails (`email_samples.csv`), the program:
- Loads and validates each email record safely.
- Extracts embedded URLs using regular expressions and parses hostnames with Python's standard library.
- Evaluates each message against **six transparent phishing detection rules**.
- Computes a numeric risk score and classifies the email as **Low**, **Medium**, or **High** risk.
- Displays the exact matched evidence, extracted links, contextual notes, and a plain-English explanation.
- Compares predicted labels against expected labels and generates an evaluation summary with accuracy, false alarms, and missed detections.

```mermaid
flowchart LR
    A["email_samples.csv"] --> B["CSV Loader & Validator"]
    B --> C["URL & Attachment Extraction"]
    C --> D["6 Rule-Based Checks"]
    D --> E["Risk Score & Label (Low / Medium / High)"]
    E --> F["Per-Email Terminal Report"]
    E --> G["Evaluation Summary & Accuracy"]
```

---

## ⚠️ 2. Problem Statement

Phishing emails remain a leading cause of credential theft and malware infections. Beginners studying cybersecurity are often told to *"spot red flags"* without seeing how software systematically inspects message wording, URLs, domains, and attachment names.

Black-box machine-learning classifiers can be difficult to interpret at the introductory level. A transparent, rule-based analyzer bridges this gap by showing **every exact indicator that triggered a score**, reminding learners that **links and attachments alone are not malicious**, and demonstrating **why simple rules can still produce false alarms or miss subtle attacks**.

---

## 🎯 3. Project Objectives

- Inspect email subjects, bodies, and sender domains for common phishing warning signs.
- Extract URLs reliably with regular expressions while avoiding automatic phishing flags on legitimate links or safe documents.
- Calculate a clear, editable risk score using transparent rule weights and thresholds.
- Assign **Low**, **Medium**, or **High** risk labels and ensure every **High-risk** classification provides **at least two distinct reasons**.
- Benchmark predictions against expected labels on a balanced dataset of **5 Safe** and **5 Suspicious** fictional emails.
- Verify core detectors, thresholds, invariants, and CSV error handling with automated `unittest` tests.

---

## ✨ 4. Key Features

- **Zero External Dependencies:** Runs entirely on Python's built-in standard library — no `pip install` required.
- **Cross-Platform Terminal UI:** Uses `pathlib`, explicit UTF-8 CSV reading, and pure ASCII terminal output for Windows, Linux, and macOS.
- **Configurable Scoring & Thresholds:** All rule weights and risk boundaries live as constants at the top of `main.py`.
- **Regex URL Extraction:** Detects `http://`, `https://`, and `www.` URLs, trims trailing sentence punctuation, and removes duplicates.
- **Smart False-Positive Controls:**
  - Legitimate links and non-flagged attachments (`.pdf`, `.docx`, etc.) add **0 points** and display an informational note.
  - Negated security reminders (e.g., *"Never share your password"*) are ignored using regex negative lookbehinds.
  - Overlapping matched phrases (e.g., `"bank details"` inside `"submit your bank details"`) are deduplicated so output stays clean.
- **Brand Impersonation Detection:** Combines leetspeak/homoglyph normalization (`0→o`, `1→l`/`i`, `3→e`, `4→a`, `5→s`, `rn→m`, `vv→w`), hyphen-token matching, and Damerau-Levenshtein edit distance `1` (catching typos and swaps such as `payapl.com`).
- **Graceful CSV Error Handling:** Safely handles missing files, non-file paths, empty CSVs, missing required headers, UTF-8 decoding errors, and malformed rows (with per-row warnings).
- **Custom CSV Support:** Accepts an optional `--csv` CLI argument to test additional datasets using the same schema.
- **Built-in Evaluation & Unit Testing:** Produces risk-tier counts, expected-vs-predicted comparison, accuracy percentage, mismatch details, and includes **14 passing `unittest` tests**.

---

## 🛠️ 5. Technology Stack

| Layer | Technology / Module | Purpose |
| --- | --- | --- |
| **Language** | Python 3.8+ *(verified on Python 3.14.3)* | Core application and unit tests |
| **Data Format** | UTF-8 CSV (`email_samples.csv`) | Stores 10 fictional sample emails |
| **Pattern Matching** | `re` | URL, attachment, urgency, and sensitive-info regex checks |
| **URL & IP Analysis** | `urllib.parse`, `ipaddress` | Safe hostname extraction and IPv4 literal validation |
| **Data & File Handling** | `csv`, `dataclasses`, `pathlib` | Structured models and cross-platform CSV loading |
| **CLI Interface** | `argparse`, `sys` | Optional `--csv` flag and exit codes |
| **Automated Testing** | `unittest`, `tempfile` | Unit tests and temporary CSV error-handling tests |
| **Third-Party Packages** | None | Standard library only |

---

## 📁 6. Project Folder Structure

```text
Email-Risk-Analyzer/
├── main.py                # Rule engine, CSV loader, risk scoring, CLI report, and evaluation summary
├── email_samples.csv      # 10 fictional sample emails (5 Safe, 5 Suspicious)
├── requirements.txt       # Documents standard-library-only setup (no pip installs required)
├── README.md              # Project documentation, methodology, and verified results
├── .gitignore             # Standard Python ignore rules (__pycache__, venvs, IDE files)
└── tests/
    └── test_analyzer.py   # 14 unittest tests covering rules, scoring, CSV handling, and invariants
```

---

## 💻 7. Installation Instructions

1. **Confirm Python 3.8+ is installed:**

   ```bash
   # Windows
   python --version

   # Linux / macOS
   python3 --version
   ```

2. **Clone the repository:**

   ```bash
   git clone https://github.com/dinesh37518/Email-Risk-Analyzer.git
   cd Email-Risk-Analyzer
   ```

3. **Dependencies:**

   No virtual environment or package installation is needed. As documented in `requirements.txt`, this project uses **only Python's built-in standard library**.

---

## 🚀 8. How to Run the Project

### Analyze the Default 10 Sample Emails

```bash
# Windows (PowerShell / Command Prompt)
python main.py

# Linux / macOS
python3 main.py
```

### Analyze a Custom CSV File

Your CSV must include the required header columns: `email_id,sender,subject,body,expected_label` (where `expected_label` is `Safe` or `Suspicious`, case-insensitive).

```bash
python main.py --csv path/to/custom_emails.csv
```

### Run the Automated Unit Tests

```bash
# Recommended discovery command
python -m unittest discover -s tests -v

# Direct execution is also supported
python tests/test_analyzer.py
```

*(On Linux/macOS, substitute `python3` if `python` is not aliased.)*

---

## 🧠 9. How the Detection System Works

Each email's combined `subject` and `body` text — plus the `sender` email domain — is inspected across **six rule categories**. Every rule returns matched evidence that is shown directly in the terminal report.

### 1. Urgent or Threatening Language (`+2`)
- **What it checks:** 11 case-insensitive word-boundary regex patterns including `urgent` / `urgently`, `immediately`, `act now`, `account (will be / has been) suspended`, `account suspension`, `within <N> hour(s)`, `action required`, `final warning` / `final notice`, `right away`, `suspend/close/lock your account`, and `limited time`.
- **Why it is a warning sign:** Attackers create artificial panic and time pressure to rush victims into clicking links or submitting data before verifying the request.

### 2. Requests for Passwords, OTPs, or Financial Details (`+4`)
- **What it checks:** Action-verb requests paired with credential/financial terms (e.g., `enter`, `verify`, `confirm`, `submit`, `provide`, `send`, `share`, `update`, `reset`, or `reply with` followed by `password`, `passcode`, `otp`, `one-time password`, `credentials`, `bank details`, `card details`, `credit/debit card`, `cvv`, `pin`), plus standalone sensitive terms (`one-time password`, `one-time passcode`, `otp`, `cvv`, `security code`, `social security number`, `ssn`, `routing number`, `account number`, `bank account details`, `card details`, `login credentials`). Uses fixed-width negative lookbehinds (`never `, `do not `, `don't `) so defensive advice like *"Never share your password"* is not flagged.
- **Why it is a warning sign:** Legitimate organizations rarely ask users to send passwords, OTP codes, CVVs, or bank details via email.

### 3. Suspicious URL Extraction & Inspection (Overview)
- **What it checks:** Extracts unique `http://`, `https://`, and `www.` links using `(?:https?://|www\.)[^\s<>"']+`, trims trailing punctuation (`.,;:!?)]}>"'`), and parses each hostname with `urllib.parse.urlparse`.
- **Why links alone are not flagged:** Normal workplace messages contain links (e.g., `https://docs.example.com/sprint-4`). Unflagged links add **0 points** and display an informational note stating that links can be legitimate.

### 4. Shortened URLs (`+3`)
- **What it checks:** Compares extracted hostnames (exact match or subdomain) against 11 common URL-shortening domains: `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `buff.ly`, `rebrand.ly`, `shorturl.at`, `cutt.ly`, and `rb.gy`.
- **Why it is a warning sign:** Shortened links mask the real destination domain, making it harder for recipients to judge where a click will lead.

### 5. Raw IPv4 Address URLs (`+4`)
- **What it checks:** Validates each parsed hostname using Python's `ipaddress.ip_address()` and checks whether it is an `IPv4Address`. Using `ipaddress` prevents false matches on invalid values like `999.999.999.999`.
- **Why it is a warning sign:** Legitimate services almost always link to registered domain names rather than raw IP addresses such as `http://192.0.2.45/login/reset`.

### 6. Brand Impersonation / Lookalike Domains (`+4`)
- **What it checks:** Inspects both extracted URL hostnames and the sender's domain (deduplicated) against 12 well-known brands (`paypal`, `google`, `microsoft`, `apple`, `amazon`, `netflix`, `facebook`, `chase`, `citibank`, `wellsfargo`, `linkedin`, `dropbox`). Official domains and their subdomains (e.g., `paypal.com`, `secure.paypal.com`) are ignored. Other domains are checked via:
  1. Leetspeak/homoglyph normalization (`0→o`, `1→l`/`i`, `3→e`, `4→a`, `5→s`, `rn→m`, `vv→w`) — e.g., `paypa1.com` → `paypal.com`.
  2. Hyphen-separated token matching (for brand names length ≥ 5) — e.g., `paypal-verify.example` → `paypal.com`.
  3. Optimal String Alignment (Damerau-Levenshtein) distance `1` (for brand names length ≥ 5) — catching single-character typos or adjacent swaps such as `payapl.com`.
- **Why it is a warning sign:** Lookalike domains exploit visual similarity to impersonate trusted companies and steal user logins.

### 7. Suspicious Attachment Extensions (`+3`)
- **What it checks:** Scans prose (after removing URLs so domain names are not mistaken for filenames) and URL paths for references to **`.exe`**, **`.scr`**, **`.bat`**, and **`.zip`** files. Common document/media extensions (`.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.txt`, `.csv`, `.png`, `.jpg`, `.jpeg`) are recognized only for informational notes (**0 points**).
- **Why it is a warning sign:** Executable and script files (`.exe`, `.scr`, `.bat`) can run malicious code directly, and `.zip` archives are frequently used to bundle or obscure harmful payloads — though `.zip` files can also be used legitimately in workplaces.

---

## ⚖️ 10. Risk Scoring Methodology

Each triggered rule category awards its weight **once per email** (preventing repeated words from artificially inflating scores while still displaying every matched clue). The weights are defined in `SCORE_WEIGHTS` inside `main.py`:

| Rule Key | Indicator Category | Score Added | Applied |
| --- | --- | :---: | --- |
| `urgent_language` | Urgent or threatening language | **`+2`** | Once per email |
| `sensitive_info_request` | Request for passwords, OTPs, or financial details | **`+4`** | Once per email |
| `shortened_url` | Shortened URL (`bit.ly`, `tinyurl.com`, etc.) | **`+3`** | Once per email |
| `ip_address_url` | URL using raw IPv4 address | **`+4`** | Once per email |
| `lookalike_domain` | Brand impersonation / lookalike domain | **`+4`** | Once per email |
| `suspicious_attachment` | Suspicious attachment reference (`.exe`, `.scr`, `.bat`, `.zip`) | **`+3`** | Once per email |

*Maximum theoretical score when all 6 categories trigger simultaneously:* `2 + 4 + 3 + 4 + 4 + 3 = 20`.

---

## 🚦 11. Risk Classification (Low / Medium / High)

Thresholds are stored directly in `main.py` and can be adjusted easily:

```python
LOW_RISK_MAX = 2       # 0 - 2   -> Low    (predicted: Safe)
MEDIUM_RISK_MAX = 5    # 3 - 5   -> Medium (predicted: Suspicious)
# Scores above MEDIUM_RISK_MAX (6+) -> High (predicted: Suspicious)
```

| Total Score | Risk Level | Predicted Label | Recommended Action |
| :---: | :---: | :---: | :--- |
| **`0 - 2`** | **Low** | `Safe` | No major rule triggers; still stay alert for unexpected requests. |
| **`3 - 5`** | **Medium** | `Suspicious` | Exercise caution and verify the sender through a trusted channel. |
| **`6+`** | **High** | `Suspicious` | Do not click links, open files, or share sensitive details. |

> **Built-in Guarantee:** Because the highest single rule awards **`+4`** points and **High** risk starts at **`6`**, every **High-risk** email is mathematically guaranteed to display **at least two distinct detection reasons**.

---

## 🖥️ 12. Sample Terminal Output

Below is verbatim output captured from running `python main.py`:

```text
========================================
       EMAIL RISK ANALYZER
========================================
Rule-based educational phishing detector
(Not a machine-learning model)

Email ID: E003
Subject: Sprint 4 Project Update and Notes
Sender: maya.patel@example.com
Expected Label: Safe

Risk Score: 0
Risk Level: LOW
Predicted Label: Safe (MATCH)

Warning Signs:
[-] No phishing warning signs detected

Extracted Links:
- https://docs.example.com/sprint-4

Notes:
[i] Web link(s) detected - links can be legitimate and are not flagged by themselves.
[i] Attachment reference(s) detected (q4_roadmap.pdf) - attachments can be legitimate and are not flagged by themselves.

Explanation:
No phishing warning signs were triggered. Links and attachment references alone do not mean an email is phishing, so this message scored Low risk.

========================================

Email ID: E006
Subject: Urgent Account Verification
Sender: security-alerts@paypa1.com
Expected Label: Suspicious

Risk Score: 10
Risk Level: HIGH
Predicted Label: Suspicious (MATCH)

Warning Signs:
[!] Urgent or threatening language (+2): urgent, immediately, act now, account will be suspended, within 24 hours
[!] Request for sensitive information (+4): verify your password, one-time password, otp
[!] Brand impersonation / lookalike domain (+4): paypa1.com resembles paypal.com

Extracted Links:
- http://paypa1.com/verify

Explanation:
This email uses urgent or threatening language, requests sensitive information such as credentials or financial details, and contains a domain that imitates a known brand (paypa1.com resembles paypal.com). Total risk score: 10 (High).

====================================================================
RISK LEVEL SUMMARY
====================================================================
Total Emails Analyzed : 10
Low Risk (0-2)        : 4
Medium Risk (3-5)     : 2
High Risk (6+)        : 4

====================================================================
EVALUATION REPORT (Expected vs Predicted)
====================================================================
ID     Expected     Predicted    Score   Risk     Outcome
--------------------------------------------------------------------
E001   Safe         Safe         0       Low      Correct
E002   Safe         Safe         0       Low      Correct
E003   Safe         Safe         0       Low      Correct
E004   Safe         Safe         0       Low      Correct
E005   Safe         Suspicious   5       Medium   False Alarm (FP)
E006   Suspicious   Suspicious   10      High     Correct
E007   Suspicious   Suspicious   10      High     Correct
E008   Suspicious   Suspicious   9       High     Correct
E009   Suspicious   Suspicious   12      High     Correct
E010   Suspicious   Suspicious   5       Medium   Correct
--------------------------------------------------------------------
Correct Classifications : 9/10 (90.0%)
Mismatches              : 1
  - False Alarms (FP)   : 1
  - Missed Detect. (FN) : 0

Mismatch Details:
- E005 (False Alarm): expected Safe, predicted Suspicious (score 5, Medium). Triggered: Urgent or threatening language, Suspicious attachment type referenced.

Disclaimer: Rule-based educational tool only - not a machine-learning model
and not a guarantee of phishing detection. Always verify suspicious messages.
====================================================================
```

---

## 📊 13. Results Table for All 10 Emails

Actual results produced by running `main.py` on `email_samples.csv` (**5 Safe**, **5 Suspicious**):

| Email ID | Expected Label | Predicted Label | Risk Score | Detection Reasons | Result |
| --- | :---: | :---: | :---: | --- | :---: |
| **E001** | Safe | Safe | 0 | None (normal meeting link noted) | Correct (Low) |
| **E002** | Safe | Safe | 0 | None (newsletter link noted) | Correct (Low) |
| **E003** | Safe | Safe | 0 | None (workspace link and `q4_roadmap.pdf` noted) | Correct (Low) |
| **E004** | Safe | Safe | 0 | None (wiki link and `onboarding_checklist.docx` noted) | Correct (Low) |
| **E005** | Safe | Suspicious | 5 | Urgent or threatening language (`+2`: `urgent`); Suspicious attachment type referenced (`+3`: `conference_slides_final.zip`) | **False Alarm (FP, Medium)** |
| **E006** | Suspicious | Suspicious | 10 | Urgent or threatening language (`+2`); Request for sensitive information (`+4`); Brand impersonation / lookalike domain (`+4`: `paypa1.com` resembles `paypal.com`) | Correct (High) |
| **E007** | Suspicious | Suspicious | 10 | Urgent or threatening language (`+2`); Request for sensitive information (`+4`); Raw IPv4 address URL (`+4`: `http://192.0.2.45/login/reset`) | Correct (High) |
| **E008** | Suspicious | Suspicious | 9 | Urgent or threatening language (`+2`); Request for sensitive information (`+4`); Suspicious attachment type referenced (`+3`: `account_statement.exe`) | Correct (High) |
| **E009** | Suspicious | Suspicious | 12 | Urgent or threatening language (`+2`); Request for sensitive information (`+4`); Shortened URL (`+3`: `https://tinyurl.com/example-prize-claim`); Suspicious attachment type referenced (`+3`: `prize_claim_form.bat`) | Correct (High) |
| **E010** | Suspicious | Suspicious | 5 | Urgent or threatening language (`+2`: `within 24 hours`); Shortened URL (`+3`: `https://bit.ly/example-parcel-404`) | Correct (Medium) |

---

## 📈 14. Accuracy and Evaluation

| Metric | Value |
| --- | :---: |
| **Total emails analyzed** | **10** (5 Safe, 5 Suspicious) |
| **Correct classifications** | **9** |
| **Incorrect classifications** | **1** |
| **Accuracy percentage** | **90.0%** |
| **Low-risk classifications (`0 - 2`)** | **4** (`E001`, `E002`, `E003`, `E004`) |
| **Medium-risk classifications (`3 - 5`)** | **2** (`E005`, `E010`) |
| **High-risk classifications (`6+`)** | **4** (`E006`, `E007`, `E008`, `E009` — 3 to 4 reasons each) |
| **False Alarms (False Positives)** | **1** (`E005`) |
| **Missed Detections (False Negatives)** | **0** |

> **Honest Benchmark Note:** `90.0%` reflects performance on **10 fictional educational emails only** and must not be interpreted as real-world phishing accuracy. All 4 High-risk emails list **3 to 4 reasons**, and **0 Safe emails** were flagged as High risk.

---

## 🔎 15. False Alarm or Missed Detection Explanation

### Actual False Alarm: `E005` (*Urgent: Final Conference Slides Archive*)

| Field | Value |
| --- | --- |
| **Email ID** | `E005` |
| **Sender** | `design-lead@example.com` |
| **Expected Label** | `Safe` |
| **Predicted Label** | `Suspicious` (**Medium**, Score `5`) |
| **Rules Triggered** | Urgent or threatening language (`+2`: `"urgent"`) + Suspicious attachment type referenced (`+3`: `conference_slides_final.zip`) |

**Why this false alarm happened:**  
`E005` represents a normal internal workplace scenario — a colleague sharing finalized conference graphics in a `.zip` archive ahead of a 5 PM print-vendor deadline. Because the rule engine evaluates text patterns **without sender reputation or workplace context**, `"urgent"` (`+2`) and `.zip` (`+3`) combined to reach score `5`, crossing the `Medium` threshold (`3 - 5`). Importantly, it was **not** escalated to `High`, and the CLI displays a note explaining that `.zip` archives can be legitimate.

**How the detection logic could be improved:**
- Differentiate **archive extensions** (`.zip`) from **executable/script extensions** (`.exe`, `.scr`, `.bat`) by giving `.zip` a lower weight (e.g., `+1` or `+2`) unless paired with unverified external senders or sensitive-info requests.
- Add **sender authentication checks** (SPF/DKIM/DMARC) and trusted internal domain verification when parsing real `.eml` headers.
- Inspect real `.zip` archive contents (without executing files) to distinguish images/PDFs from hidden scripts or executables.

**Note on Missed Detections:**  
Although there were **0 missed detections** in this 10-email sample set, a calm, polite spear-phishing email with **no urgent keywords**, **no explicit credential request**, and a **newly registered non-lookalike domain** would score `0` (`Low` risk) under these rules — a realistic **false negative**.

---

## 🧪 16. Automated Testing

The test suite in `tests/test_analyzer.py` uses Python's built-in `unittest` module and contains **14 tests** across two test classes:

- **`TestDetectionRules` (9 tests):**
  - `test_urgent_phrase_detection`
  - `test_no_false_urgency_in_normal_text`
  - `test_sensitive_info_request_detection`
  - `test_negated_security_reminder_not_flagged`
  - `test_url_extraction_with_regex`
  - `test_shortened_url_detection`
  - `test_raw_ip_url_detection`
  - `test_lookalike_brand_domain_detection` *(including confirming official `paypal.com` and `secure.paypal.com` pass)*
  - `test_attachment_detection` *(covering `.exe`, `.scr`, `.bat`, `.zip`, and benign `.pdf`)*
- **`TestRiskScoringAndClassification` (5 tests):**
  - `test_risk_label_thresholds` *(boundary checks for `0`, `2`, `3`, `5`, `6`, `12`)*
  - `test_risk_score_calculation`
  - `test_safe_email_with_link_and_pdf_not_flagged_high`
  - `test_high_risk_sample_emails_have_at_least_two_reasons` *(also asserts 10 rows, 5 Safe / 5 Suspicious, and 0 Safe emails classified as High)*
  - `test_graceful_csv_error_handling` *(missing file, missing header column, and skipping invalid rows)*

**Verified Test Output (`python -m unittest discover -s tests -v`):**

```text
Ran 14 tests in 0.029s

OK
```

---

## 🚧 17. Limitations

- **Static regex/keyword rules:** Attackers can rephrase text, use synonyms, add obfuscated spacing, or embed phishing text inside images that plain-text rules cannot inspect.
- **No sender authentication verification:** Does not inspect email headers for SPF, DKIM, DMARC, or `From` vs. `Reply-To` mismatches.
- **Fixed educational lists:** `SHORTENED_DOMAINS` (11 services) and `KNOWN_BRANDS` (12 brands) are static dictionaries; unlisted shorteners or regional brands are not flagged.
- **Simplified domain parsing:** Drops only the final dot-separated label instead of using a full Public Suffix List (e.g., for multi-part TLDs like `.co.uk` or `.com.au`), and does not detect Unicode/Punycode (`xn--`) IDN homograph attacks.
- **Text-only attachment scanning:** Checks filename references in text and URL paths rather than real MIME attachment bytes or file magic numbers.
- **Offline only:** Does not expand shortened URLs, query reputation feeds, or sandbox links/attachments.
- **Small fictional dataset:** Ten sample emails illustrate concepts and edge cases but cannot represent real-world email volume or adversary variety.

---

## 🔮 18. Future Enhancements

- Parse real `.eml` files with Python's `email` module to inspect `From` / `Reply-To` mismatches, display-name spoofing, and real MIME attachments.
- Differentiate `.zip` archive weights from executable/script extensions (`.exe`, `.scr`, `.bat`).
- Add Punycode (`xn--`) and mixed-script Unicode homograph detection.
- Integrate a Public Suffix List for accurate registrable-domain parsing.
- Parse HTML email bodies to catch anchor text that displays a safe URL while linking elsewhere.
- Add optional JSON/CSV report export flags for logging and visualization.
- Expand the evaluation dataset with subtle spear-phishing examples to measure false negatives alongside false positives.

---

## 🛡️ 19. Cybersecurity Disclaimer

This repository is created **strictly for educational and defensive cybersecurity purposes**.

- Every email, sender, domain (`example.com`, `example.org`, `.example`), and IPv4 address (`192.0.2.45`, reserved for documentation under RFC 5737) in `email_samples.csv` is **completely fictional**.
- No real personal emails, passwords, OTPs, bank account numbers, or private records are included.
- **Do not click** any shortened or lookalike example URLs displayed in the CSV, terminal output, or this README.
- Never paste real credentials or sensitive personal data into sample files or push private information to a public repository.
- Do not rely on this educational script to protect real inboxes or guarantee whether a message is safe or malicious. Always verify suspicious emails through an independent, trusted channel.

---

## 👨‍💻 20. Author Information and GitHub Links

- **Author:** Dineshkumar M
- **GitHub Profile:** [github.com/dinesh37518](https://github.com/dinesh37518)
- **Repository:** [github.com/dinesh37518/Email-Risk-Analyzer](https://github.com/dinesh37518/Email-Risk-Analyzer)

---

<div align="center">

*Built for transparent, beginner-friendly cybersecurity education.*

</div>
