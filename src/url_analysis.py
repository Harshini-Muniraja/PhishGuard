
import re
from urllib.parse import urlparse

TRUSTED_BRANDS = [
    "google",
    "amazon",
    "paypal",
    "microsoft",
    "apple",
    "facebook",
    "netflix"
]

TRUSTED_DOMAINS = {
    "google": ["google.com", "google.co.uk"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.in"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "netflix": ["netflix.com"]
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "tiny.cc",
    "rebrand.ly",
    "shorturl.at"
}


def extract_urls(text):
    """Extract URLs from email text."""
    if not isinstance(text, str):
        return []

    pattern = r'https?://[^\s]+|www\.[^\s]+'
    return re.findall(pattern, text)


def detect_lookalike_brand(domain):
    """Flag brand names in domains not matching known official domains."""
    domain = domain.lower().removeprefix("www.")

    for brand in TRUSTED_BRANDS:
        if brand in domain:
            allowed = TRUSTED_DOMAINS[brand]

            if not any(
                domain == trusted or domain.endswith("." + trusted)
                for trusted in allowed
            ):
                return brand

    return None


def analyze_url(url):
    """Check a URL for suspicious characteristics."""

    url = url.rstrip(".,!?;:)]}")
    
    if url.startswith("www."):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]

    if domain.startswith("www."):
        domain = domain[4:]

    risk_score = 0
    warnings = []

    # Check URL shorteners
    if domain in SHORTENER_DOMAINS:
        risk_score += 2
        warnings.append(
            "Uses a URL shortening service that may hide the destination"
        )

    # Check lookalike brand domains
    suspicious_brand = detect_lookalike_brand(domain)

    if suspicious_brand:
        risk_score += 2
        warnings.append(
            f"Domain may be impersonating the brand: {suspicious_brand}"
        )

    # Check HTTP connection
    if parsed.scheme == "http":
        risk_score += 1
        warnings.append("Uses an unsecured HTTP connection")

    # Check @ symbol
    if "@" in url:
        risk_score += 2
        warnings.append("Contains an @ symbol")

    # Check unusually long URLs
    if len(url) > 75:
        risk_score += 1
        warnings.append("Unusually long URL")

    # Check IP address domains
    if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
        risk_score += 2
        warnings.append(
            "Uses an IP address instead of a domain name"
        )

    # Check multiple hyphens
    if domain.count("-") >= 2:
        risk_score += 1
        warnings.append("Domain contains multiple hyphens")

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "warnings": warnings
    }


def analyze_email_urls(email_text):
    """Analyze all URLs found in an email."""
    urls = extract_urls(email_text)

    return [analyze_url(url) for url in urls]
