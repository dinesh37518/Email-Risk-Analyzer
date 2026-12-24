"""Email Risk Analyzer - Rule-based educational phishing detector.

Analyzes fictional or sample emails from a CSV file using transparent,
configurable rules, assigns a risk score and Low/Medium/High label,
explains every finding, and evaluates predictions against expected labels.

Note: This is a rule-based educational cybersecurity tool, NOT a
machine-learning model, and it cannot guarantee phishing detection.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Configurable Scoring Weights & Risk Thresholds
# Adjust these values freely to experiment with rule sensitivity.
# ---------------------------------------------------------------------------
SCORE_WEIGHTS: dict[str, int] = {
    "urgent_language": 2,
    "sensitive_info_request": 4,
    "shortened_url": 3,
    "ip_address_url": 4,
    "lookalike_domain": 4,
    "suspicious_attachment": 3,
}

# Risk label thresholds (inclusive upper bounds)
LOW_RISK_MAX: int = 2       # 0 - 2   -> Low    (treated as Safe)
MEDIUM_RISK_MAX: int = 5    # 3 - 5   -> Medium (treated as Suspicious)
# Scores above MEDIUM_RISK_MAX (6+) -> High   (treated as Suspicious)


# ---------------------------------------------------------------------------
# Rule Data & Compiled Regular Expressions
# ---------------------------------------------------------------------------
REQUIRED_CSV_COLUMNS: tuple[str, ...] = (
    "email_id",
    "sender",
    "subject",
    "body",
    "expected_label",
)

VALID_EXPECTED_LABELS: dict[str, str] = {
    "safe": "Safe",
    "suspicious": "Suspicious",
}

# Common URL-shortening domains that can hide the true destination.
SHORTENED_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "shorturl.at",
        "cutt.ly",
        "rb.gy",
    }
)

# Well-known brands mapped to their official canonical domains.
# Any domain closely imitating these names (without being an official domain
# or subdomain) is flagged as a potential lookalike.
KNOWN_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.co.uk"),
    "google": ("google.com", "google.co.uk"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.co.uk"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "chase": ("chase.com",),
    "citibank": ("citibank.com", "citi.com"),
    "wellsfargo": ("wellsfargo.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
}

# Risky attachment extensions frequently abused to deliver malware or hide payloads.
SUSPICIOUS_EXTENSIONS: frozenset[str] = frozenset({".exe", ".scr", ".bat", ".zip"})

# Common document/media extensions recognized only for informational notes.
SAFE_INFO_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".png", ".jpg", ".jpeg"}
)

# Regex to extract http://, https://, and www. URLs from email text.
URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)

# Trailing punctuation that commonly follows a URL in natural sentences.
TRAILING_URL_PUNCTUATION = ".,;:!?)]}>\"'"

# Regex to detect attachment filenames referenced in email prose.
ALL_TRACKED_EXTENSIONS = sorted(
    ext.lstrip(".") for ext in (SUSPICIOUS_EXTENSIONS | SAFE_INFO_EXTENSIONS)
)
ATTACHMENT_PATTERN = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9._-]*\.(?:" + "|".join(ALL_TRACKED_EXTENSIONS) + r"))\b",
    re.IGNORECASE,
)

# Urgent or threatening phrasing patterns (case-insensitive).
URGENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\burgent(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bimmediately\b", re.IGNORECASE),
    re.compile(r"\bact now\b", re.IGNORECASE),
    re.compile(r"\baccount\s+(?:will be\s+|has been\s+)?suspended\b", re.IGNORECASE),
    re.compile(r"\baccount suspension\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+\d+\s+hours?\b", re.IGNORECASE),
    re.compile(r"\baction required\b", re.IGNORECASE),
    re.compile(r"\bfinal\s+(?:warning|notice)\b", re.IGNORECASE),
    re.compile(r"\bright away\b", re.IGNORECASE),
    re.compile(r"\b(?:suspend|close|lock)\s+your\s+account\b", re.IGNORECASE),
    re.compile(r"\blimited time\b", re.IGNORECASE),
)

# Patterns that detect requests for passwords, OTPs, or financial details.
# Negative lookbehinds avoid flagging simple defensive reminders such as
# "Never share your password" or "Do not share your OTP".
SENSITIVE_INFO_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<!never )(?<!do not )(?<!don't )"
        r"\b(?:enter|verify|confirm|submit|provide|send|share|update|reset|reply with)"
        r"\s+(?:your\s+)?(?:current\s+|new\s+|account\s+|login\s+)?"
        r"(?:password|passcode|otp|one-time password|one-time passcode|"
        r"credentials|bank details|bank account|card details|credit card|"
        r"debit card|cvv|pin)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:one-time password|one-time passcode|otp|cvv|security code|"
        r"social security number|ssn|routing number|account number)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:bank(?:ing)?\s+(?:account\s+)?details|card\s+details|"
        r"credit\s+card(?:\s+details|\s+number)?|"
        r"debit\s+card(?:\s+details|\s+number)?|"
        r"login\s+credentials)\b",
        re.IGNORECASE,
    ),
)

# Simple character substitution map for common lookalike tricks (e.g., 1 -> l, 0 -> o).
LEETSPEAK_CHAR_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
    }
)
LEETSPEAK_ALT_I_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
    }
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------
@dataclass
class EmailRecord:
    """Represents a single email loaded from CSV."""

    email_id: str
    sender: str
    subject: str
    body: str
    expected_label: str


@dataclass
class Finding:
    """Represents a single triggered phishing rule."""

    rule_key: str
    label: str
    points: int
    evidence: list[str]
    explanation_phrase: str


@dataclass
class AnalysisResult:
    """Structured output of analyzing one EmailRecord."""

    email: EmailRecord
    score: int
    risk_level: str
    predicted_label: str
    findings: list[Finding] = field(default_factory=list)
    extracted_links: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    explanation: str = ""

    @property
    def is_correct(self) -> bool:
        """Return True if the predicted binary label matches the CSV label."""
        return self.predicted_label == self.email.expected_label


@dataclass
class EvaluationSummary:
    """Aggregate statistics across all analyzed emails."""

    total: int
    risk_counts: dict[str, int]
    correct: int
    mismatches: list[AnalysisResult]
    false_positives: list[AnalysisResult]
    false_negatives: list[AnalysisResult]

    @property
    def accuracy_percent(self) -> float:
        """Return correct classification percentage (0.0 when empty)."""
        if self.total == 0:
            return 0.0
        return (self.correct / self.total) * 100.0


# ---------------------------------------------------------------------------
# URL, Domain, and Attachment Helper Functions
# ---------------------------------------------------------------------------
def extract_urls(text: str) -> list[str]:
    """Extract unique URLs from text using a regular expression."""
    urls: list[str] = []
    seen: set[str] = set()

    for match in URL_PATTERN.finditer(text):
        cleaned = match.group(0).rstrip(TRAILING_URL_PUNCTUATION)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)

    return urls


def get_hostname(url: str) -> Optional[str]:
    """Safely extract a lowercase hostname from a URL string."""
    candidate = url if re.match(r"^https?://", url, re.IGNORECASE) else f"http://{url}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None

    if not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip(".")


def extract_sender_domain(sender: str) -> Optional[str]:
    """Extract the domain portion from a fictional sender email address."""
    cleaned = sender.strip().strip("<>")
    if "@" not in cleaned:
        return None
    domain = cleaned.rsplit("@", 1)[1].strip().lower().rstrip(".")
    return domain or None


def is_raw_ipv4_host(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 address literal."""
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return isinstance(address, ipaddress.IPv4Address)


def is_shortened_domain(hostname: str) -> bool:
    """Return True if hostname belongs to a known URL-shortening service."""
    return any(
        hostname == short_domain or hostname.endswith(f".{short_domain}")
        for short_domain in SHORTENED_DOMAINS
    )


def _normalize_lookalike(text: str, map_one_to_i: bool = False) -> str:
    """Normalize common leetspeak and multi-character lookalike substitutions."""
    table = LEETSPEAK_ALT_I_MAP if map_one_to_i else LEETSPEAK_CHAR_MAP
    normalized = text.lower().translate(table)
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized


def _damerau_levenshtein_distance(a: str, b: str) -> int:
    """Compute Optimal String Alignment distance (handles single swaps)."""
    len_a, len_b = len(a), len(b)
    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]

    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposition

    return dp[len_a][len_b]


def detect_lookalike_brand(hostname: str) -> Optional[str]:
    """Return the imitated brand name if hostname resembles a known brand."""
    if not hostname or is_raw_ipv4_host(hostname):
        return None

    # Ignore official domains and their legitimate subdomains.
    for official_domains in KNOWN_BRANDS.values():
        for official in official_domains:
            if hostname == official or hostname.endswith(f".{official}"):
                return None

    # Inspect domain labels excluding the final TLD label (simple educational heuristic).
    labels = hostname.split(".")
    if len(labels) < 2:
        return None
    candidate_labels = labels[:-1]

    for label in candidate_labels:
        # Ignore common generic prefixes.
        if label in {"www", "mail", "login", "secure", "account", "support"}:
            continue

        # Build normalized variants for both whole labels and hyphen-separated tokens.
        parts = [part for part in label.split("-") if part]
        variants: set[str] = {
            label,
            _normalize_lookalike(label, map_one_to_i=False),
            _normalize_lookalike(label, map_one_to_i=True),
        }
        token_variants: set[str] = set()
        for part in parts:
            token_variants.add(part)
            token_variants.add(_normalize_lookalike(part, map_one_to_i=False))
            token_variants.add(_normalize_lookalike(part, map_one_to_i=True))

        for brand, official_domains in KNOWN_BRANDS.items():
            canonical = official_domains[0]

            # Exact homoglyph match (e.g., paypa1.com -> paypal.com, g00gle.com -> google.com)
            if brand in variants:
                return canonical

            # Brand embedded as a distinct hyphen-separated token (e.g., paypal-verify.example)
            if len(brand) >= 5 and brand in token_variants:
                return canonical

            # Single-character typo or adjacent transposition (e.g., payapl.com, microsft.com)
            if len(brand) >= 5:
                for variant in variants:
                    if abs(len(variant) - len(brand)) <= 1:
                        if _damerau_levenshtein_distance(variant, brand) == 1:
                            return canonical

    return None


def extract_attachments(text: str, urls: Iterable[str]) -> tuple[list[str], list[str]]:
    """Return (suspicious_files, other_files) referenced in text or URL paths."""
    suspicious: list[str] = []
    other: list[str] = []
    seen_suspicious: set[str] = set()
    seen_other: set[str] = set()

    # Remove URLs before scanning prose so domains aren't confused with filenames.
    scrubbed = URL_PATTERN.sub(" ", text)

    def _record(filename: str) -> None:
        ext = Path(filename).suffix.lower()
        lower_name = filename.lower()
        if ext in SUSPICIOUS_EXTENSIONS:
            if lower_name not in seen_suspicious:
                seen_suspicious.add(lower_name)
                suspicious.append(filename)
        elif ext in SAFE_INFO_EXTENSIONS:
            if lower_name not in seen_other:
                seen_other.add(lower_name)
                other.append(filename)

    for match in ATTACHMENT_PATTERN.finditer(scrubbed):
        _record(match.group(1))

    # Also check URL paths in case a link points directly to a risky file type.
    for url in urls:
        candidate = url if re.match(r"^https?://", url, re.IGNORECASE) else f"http://{url}"
        try:
            path = urlparse(candidate).path
        except ValueError:
            continue
        filename = Path(path).name
        if filename and Path(filename).suffix.lower() in SUSPICIOUS_EXTENSIONS:
            _record(filename)

    return suspicious, other


# ---------------------------------------------------------------------------
# Individual Detection Rules
# ---------------------------------------------------------------------------
def _find_unique_matches(patterns: tuple[re.Pattern[str], ...], text: str) -> list[str]:
    """Return deduplicated lowercase matches across multiple regex patterns."""
    matches: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            phrase = " ".join(match.group(0).split()).lower()
            if phrase and phrase not in seen:
                seen.add(phrase)
                matches.append(phrase)

    # Drop shorter phrases that are already contained inside a longer match
    # (e.g., drop "bank details" when "submit your bank details" is present).
    filtered: list[str] = []
    for phrase in matches:
        if any(phrase != other and phrase in other for other in matches):
            continue
        filtered.append(phrase)
    return filtered


def detect_urgent_language(text: str) -> list[str]:
    """Detect urgent or threatening phrasing in combined email text."""
    return _find_unique_matches(URGENT_PATTERNS, text)


def detect_sensitive_info_requests(text: str) -> list[str]:
    """Detect requests for passwords, OTPs, or financial details."""
    return _find_unique_matches(SENSITIVE_INFO_PATTERNS, text)


def assign_risk_level(score: int) -> str:
    """Map a numeric risk score to Low, Medium, or High."""
    if score <= LOW_RISK_MAX:
        return "Low"
    if score <= MEDIUM_RISK_MAX:
        return "Medium"
    return "High"


def risk_level_to_label(risk_level: str) -> str:
    """Convert a three-tier risk level into a Safe/Suspicious evaluation label."""
    return "Safe" if risk_level == "Low" else "Suspicious"


def _join_phrases(phrases: list[str]) -> str:
    """Format a list of explanation clauses in natural English."""
    if not phrases:
        return ""
    if len(phrases) == 1:
        return phrases[0]
    if len(phrases) == 2:
        return f"{phrases[0]} and {phrases[1]}"
    return ", ".join(phrases[:-1]) + f", and {phrases[-1]}"


# ---------------------------------------------------------------------------
# Core Rule Engine
# ---------------------------------------------------------------------------
def analyze_email(email: EmailRecord) -> AnalysisResult:
    """Analyze a single email using transparent, rule-based phishing checks."""
    combined_text = f"{email.subject}\n{email.body}"
    extracted_links = extract_urls(combined_text)

    findings: list[Finding] = []
    notes: list[str] = []

    # 1. Urgent or threatening language
    urgent_matches = detect_urgent_language(combined_text)
    if urgent_matches:
        findings.append(
            Finding(
                rule_key="urgent_language",
                label="Urgent or threatening language",
                points=SCORE_WEIGHTS["urgent_language"],
                evidence=urgent_matches,
                explanation_phrase="uses urgent or threatening language",
            )
        )

    # 2. Requests for passwords, OTPs, or financial details
    sensitive_matches = detect_sensitive_info_requests(combined_text)
    if sensitive_matches:
        findings.append(
            Finding(
                rule_key="sensitive_info_request",
                label="Request for sensitive information",
                points=SCORE_WEIGHTS["sensitive_info_request"],
                evidence=sensitive_matches,
                explanation_phrase="requests sensitive information such as credentials or financial details",
            )
        )

    # 3-5. Inspect extracted URLs and sender domain
    shortened_hits: list[str] = []
    ip_hits: list[str] = []
    lookalike_hits: list[str] = []
    seen_lookalike_hosts: set[str] = set()

    for url in extracted_links:
        hostname = get_hostname(url)
        if not hostname:
            continue

        if is_shortened_domain(hostname):
            shortened_hits.append(url)
        elif is_raw_ipv4_host(hostname):
            ip_hits.append(url)
        else:
            imitated = detect_lookalike_brand(hostname)
            if imitated and hostname not in seen_lookalike_hosts:
                seen_lookalike_hosts.add(hostname)
                lookalike_hits.append(f"{hostname} resembles {imitated}")

    # Also check the sender domain for brand impersonation (deduplicated against URLs).
    sender_domain = extract_sender_domain(email.sender)
    if sender_domain and sender_domain not in seen_lookalike_hosts:
        imitated = detect_lookalike_brand(sender_domain)
        if imitated:
            seen_lookalike_hosts.add(sender_domain)
            lookalike_hits.append(f"sender domain {sender_domain} resembles {imitated}")

    if shortened_hits:
        findings.append(
            Finding(
                rule_key="shortened_url",
                label="Shortened URL detected",
                points=SCORE_WEIGHTS["shortened_url"],
                evidence=shortened_hits,
                explanation_phrase="contains a shortened URL that hides the real destination",
            )
        )

    if ip_hits:
        findings.append(
            Finding(
                rule_key="ip_address_url",
                label="Raw IPv4 address URL detected",
                points=SCORE_WEIGHTS["ip_address_url"],
                evidence=ip_hits,
                explanation_phrase="links directly to a raw IPv4 address instead of a named domain",
            )
        )

    if lookalike_hits:
        findings.append(
            Finding(
                rule_key="lookalike_domain",
                label="Brand impersonation / lookalike domain",
                points=SCORE_WEIGHTS["lookalike_domain"],
                evidence=lookalike_hits,
                explanation_phrase=(
                    "contains a domain that imitates a known brand "
                    f"({'; '.join(lookalike_hits)})"
                ),
            )
        )

    # 6. Suspicious attachment references
    suspicious_files, other_files = extract_attachments(combined_text, extracted_links)
    if suspicious_files:
        findings.append(
            Finding(
                rule_key="suspicious_attachment",
                label="Suspicious attachment type referenced",
                points=SCORE_WEIGHTS["suspicious_attachment"],
                evidence=suspicious_files,
                explanation_phrase=(
                    "references a potentially risky attachment type "
                    f"({', '.join(suspicious_files)})"
                ),
            )
        )

    # Educational notes reminding users that links and attachments can be legitimate.
    if extracted_links and not (shortened_hits or ip_hits or lookalike_hits):
        notes.append(
            "Web link(s) detected - links can be legitimate and are not flagged by themselves."
        )
    if other_files:
        notes.append(
            f"Attachment reference(s) detected ({', '.join(other_files)}) - "
            "attachments can be legitimate and are not flagged by themselves."
        )
    if suspicious_files:
        exts = {Path(name).suffix.lower() for name in suspicious_files}
        if exts == {".zip"}:
            notes.append(
                "Archive files such as .zip can also be used legitimately by colleagues, "
                "so always verify context and sender identity."
            )
        else:
            notes.append(
                "Unexpected executable or script attachments (.exe, .scr, .bat) carry high risk; "
                "verify the sender through a trusted channel before opening any file."
            )

    score = sum(finding.points for finding in findings)
    risk_level = assign_risk_level(score)
    predicted_label = risk_level_to_label(risk_level)

    if findings:
        clauses = _join_phrases([f.explanation_phrase for f in findings])
        explanation = f"This email {clauses}. Total risk score: {score} ({risk_level})."
        if risk_level == "Medium" and len(findings) <= 2:
            explanation += (
                " Treat Medium-risk emails with caution and verify the sender through a trusted channel."
            )
    else:
        explanation = (
            "No phishing warning signs were triggered. Links and attachment references alone "
            "do not mean an email is phishing, so this message scored Low risk."
        )

    return AnalysisResult(
        email=email,
        score=score,
        risk_level=risk_level,
        predicted_label=predicted_label,
        findings=findings,
        extracted_links=extracted_links,
        notes=notes,
        explanation=explanation,
    )


# ---------------------------------------------------------------------------
# CSV Loading with Graceful Error Handling
# ---------------------------------------------------------------------------
def load_emails_from_csv(csv_path: Path) -> tuple[list[EmailRecord], list[str]]:
    """Load valid EmailRecord rows from a CSV file, returning (emails, warnings)."""
    warnings: list[str] = []
    emails: list[EmailRecord] = []

    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")
    if not csv_path.is_file():
        raise ValueError(f"Path is not a file: {csv_path}")

    try:
        with csv_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise ValueError("CSV file is empty or missing a header row.")

            normalized_headers = {name.strip() for name in reader.fieldnames if name}
            missing_columns = [col for col in REQUIRED_CSV_COLUMNS if col not in normalized_headers]
            if missing_columns:
                raise ValueError(
                    "CSV file is missing required column(s): " + ", ".join(missing_columns)
                )

            for row_number, row in enumerate(reader, start=2):
                # Skip rows with extra/missing columns cleanly.
                if None in row or any(row.get(col) is None for col in REQUIRED_CSV_COLUMNS):
                    warnings.append(f"Row {row_number} skipped: malformed column count.")
                    continue

                email_id = row["email_id"].strip()
                sender = row["sender"].strip()
                subject = row["subject"].strip()
                body = row["body"].strip()
                raw_label = row["expected_label"].strip().lower()

                if not email_id:
                    warnings.append(f"Row {row_number} skipped: missing email_id.")
                    continue
                if not subject and not body:
                    warnings.append(f"Row {row_number} ({email_id}) skipped: empty subject and body.")
                    continue
                if raw_label not in VALID_EXPECTED_LABELS:
                    warnings.append(
                        f"Row {row_number} ({email_id}) skipped: invalid expected_label "
                        f"'{row['expected_label']}' (expected 'Safe' or 'Suspicious')."
                    )
                    continue

                emails.append(
                    EmailRecord(
                        email_id=email_id,
                        sender=sender,
                        subject=subject,
                        body=body,
                        expected_label=VALID_EXPECTED_LABELS[raw_label],
                    )
                )
    except UnicodeDecodeError as exc:
        raise ValueError(f"CSV file could not be decoded as UTF-8: {exc}") from exc
    except csv.Error as exc:
        raise ValueError(f"CSV parsing error: {exc}") from exc

    return emails, warnings


def evaluate_results(results: list[AnalysisResult]) -> EvaluationSummary:
    """Compute risk-tier counts, accuracy, and mismatches."""
    risk_counts = {"Low": 0, "Medium": 0, "High": 0}
    correct = 0
    mismatches: list[AnalysisResult] = []
    false_positives: list[AnalysisResult] = []
    false_negatives: list[AnalysisResult] = []

    for result in results:
        risk_counts[result.risk_level] += 1
        if result.is_correct:
            correct += 1
        else:
            mismatches.append(result)
            if result.email.expected_label == "Safe" and result.predicted_label == "Suspicious":
                false_positives.append(result)
            else:
                false_negatives.append(result)

    return EvaluationSummary(
        total=len(results),
        risk_counts=risk_counts,
        correct=correct,
        mismatches=mismatches,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )


# ---------------------------------------------------------------------------
# Terminal Display Formatting
# ---------------------------------------------------------------------------
def format_result(result: AnalysisResult) -> str:
    """Format one AnalysisResult for clean terminal display."""
    outcome = "MATCH" if result.is_correct else "MISMATCH"
    lines = [
        f"Email ID: {result.email.email_id}",
        f"Subject: {result.email.subject}",
        f"Sender: {result.email.sender}",
        f"Expected Label: {result.email.expected_label}",
        "",
        f"Risk Score: {result.score}",
        f"Risk Level: {result.risk_level.upper()}",
        f"Predicted Label: {result.predicted_label} ({outcome})",
        "",
        "Warning Signs:",
    ]

    if result.findings:
        for finding in result.findings:
            evidence_text = ", ".join(finding.evidence)
            lines.append(f"[!] {finding.label} (+{finding.points}): {evidence_text}")
    else:
        lines.append("[-] No phishing warning signs detected")

    lines.append("")
    lines.append("Extracted Links:")
    if result.extracted_links:
        for link in result.extracted_links:
            lines.append(f"- {link}")
    else:
        lines.append("- None")

    if result.notes:
        lines.append("")
        lines.append("Notes:")
        for note in result.notes:
            lines.append(f"[i] {note}")

    lines.extend(["", "Explanation:", result.explanation])
    return "\n".join(lines)


def format_evaluation_report(results: list[AnalysisResult], summary: EvaluationSummary) -> str:
    """Format the aggregate counts and evaluation table."""
    divider = "=" * 68
    lines = [
        divider,
        "RISK LEVEL SUMMARY",
        divider,
        f"Total Emails Analyzed : {summary.total}",
        f"Low Risk (0-{LOW_RISK_MAX})        : {summary.risk_counts['Low']}",
        f"Medium Risk ({LOW_RISK_MAX + 1}-{MEDIUM_RISK_MAX})     : {summary.risk_counts['Medium']}",
        f"High Risk ({MEDIUM_RISK_MAX + 1}+)        : {summary.risk_counts['High']}",
        "",
        divider,
        "EVALUATION REPORT (Expected vs Predicted)",
        divider,
        f"{'ID':<6} {'Expected':<12} {'Predicted':<12} {'Score':<7} {'Risk':<8} {'Outcome'}",
        "-" * 68,
    ]

    for result in results:
        if result.is_correct:
            outcome = "Correct"
        elif result.email.expected_label == "Safe":
            outcome = "False Alarm (FP)"
        else:
            outcome = "Missed Detection (FN)"

        lines.append(
            f"{result.email.email_id:<6} "
            f"{result.email.expected_label:<12} "
            f"{result.predicted_label:<12} "
            f"{result.score:<7} "
            f"{result.risk_level:<8} "
            f"{outcome}"
        )

    lines.extend(
        [
            "-" * 68,
            f"Correct Classifications : {summary.correct}/{summary.total} ({summary.accuracy_percent:.1f}%)",
            f"Mismatches              : {len(summary.mismatches)}",
            f"  - False Alarms (FP)   : {len(summary.false_positives)}",
            f"  - Missed Detect. (FN) : {len(summary.false_negatives)}",
        ]
    )

    if summary.mismatches:
        lines.append("")
        lines.append("Mismatch Details:")
        for item in summary.mismatches:
            kind = "False Alarm" if item.email.expected_label == "Safe" else "Missed Detection"
            reasons = ", ".join(f.label for f in item.findings) or "No rules triggered"
            lines.append(
                f"- {item.email.email_id} ({kind}): expected {item.email.expected_label}, "
                f"predicted {item.predicted_label} (score {item.score}, {item.risk_level}). "
                f"Triggered: {reasons}."
            )

    lines.extend(
        [
            "",
            "Disclaimer: Rule-based educational tool only - not a machine-learning model",
            "and not a guarantee of phishing detection. Always verify suspicious messages.",
            divider,
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    """Run the Email Risk Analyzer CLI."""
    parser = argparse.ArgumentParser(
        description="Analyze sample emails for common phishing indicators using rule-based checks."
    )
    default_csv = Path(__file__).resolve().parent / "email_samples.csv"
    parser.add_argument(
        "--csv",
        type=Path,
        default=default_csv,
        help="Path to the email CSV file (default: email_samples.csv next to main.py).",
    )
    args = parser.parse_args(argv)

    banner = "=" * 40
    print(banner)
    print("       EMAIL RISK ANALYZER")
    print(banner)
    print("Rule-based educational phishing detector")
    print("(Not a machine-learning model)\n")

    try:
        emails, warnings = load_emails_from_csv(args.csv)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error loading CSV data: {exc}", file=sys.stderr)
        return 1

    for warning in warnings:
        print(f"[WARNING] {warning}", file=sys.stderr)

    if not emails:
        print("No valid emails found to analyze.", file=sys.stderr)
        return 1

    results = [analyze_email(email) for email in emails]
    for result in results:
        print(format_result(result))
        print(f"\n{banner}\n")

    summary = evaluate_results(results)
    print(format_evaluation_report(results, summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
