
import re
from difflib import SequenceMatcher

FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com"
}

TRUSTED_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "google.co.uk"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "netflix": ["netflix.com"]
}

SUSPICIOUS_KEYWORDS = [
    "verify",
    "secure",
    "security",
    "account",
    "login",
    "update",
    "support",
    "alert",
    "confirm"
]


def detect_lookalike_domain(domain):
    """Detect domains with brand names or similar spellings."""

    domain = domain.lower()
    warnings = []

    for brand, trusted_domains in TRUSTED_BRANDS.items():

        # Skip known trusted domains and their subdomains
        if any(
            domain == trusted or domain.endswith("." + trusted)
            for trusted in trusted_domains
        ):
            continue

        domain_without_tld = domain.split(".")[0]

        normalized = (
            domain_without_tld
            .replace("0", "o")
            .replace("1", "l")
            .replace("3", "e")
            .replace("5", "s")
        )

        similarity = SequenceMatcher(
            None, brand, normalized
        ).ratio()

        if brand in normalized or similarity >= 0.80:
            warnings.append(
                f"Domain may be impersonating the brand: {brand}"
            )

    return warnings


def analyze_sender(sender_email):
    """Analyze an email sender address for suspicious patterns."""

    if not isinstance(sender_email, str) or not sender_email.strip():
        return {
            "sender": "",
            "domain": "",
            "risk_score": 0,
            "warnings": ["No sender email provided"]
        }

    sender_email = sender_email.strip().lower()

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender_email):
        return {
            "sender": sender_email,
            "domain": "",
            "risk_score": 0,
            "warnings": ["Invalid email address format"]
        }

    local_part, domain = sender_email.split("@")

    warnings = []
    risk_score = 0

    if domain in FREE_EMAIL_PROVIDERS:
        warnings.append("Sender uses a free email provider")
        risk_score += 1

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in local_part or keyword in domain:
            warnings.append(
                f"Suspicious keyword found in sender address: {keyword}"
            )
            risk_score += 2

    lookalike_warnings = detect_lookalike_domain(domain)

    for warning in lookalike_warnings:
        warnings.append(warning)
        risk_score += 3

    risk_score = min(risk_score, 10)

    return {
        "sender": sender_email,
        "domain": domain,
        "risk_score": risk_score,
        "warnings": warnings
    }
