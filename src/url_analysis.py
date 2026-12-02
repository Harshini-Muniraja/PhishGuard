
import re
from urllib.parse import urlparse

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


def analyze_url(url):
    """Check a URL for suspicious characteristics."""

    if url.startswith("www."):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # Remove port number and www prefix for domain comparison
    domain = domain.split(":")[0]
    if domain.startswith("www."):
        domain = domain[4:]

    risk_score = 0
    warnings = []

    if domain in SHORTENER_DOMAINS:
        risk_score += 2
        warnings.append(
            "Uses a URL shortening service that may hide the destination"
        )

    if parsed.scheme == "http":
        risk_score += 1
        warnings.append("Uses an unsecured HTTP connection")

    if "@" in url:
        risk_score += 2
        warnings.append("Contains an @ symbol")

    if len(url) > 75:
        risk_score += 1
        warnings.append("Unusually long URL")

    if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
        risk_score += 2
        warnings.append(
            "Uses an IP address instead of a domain name"
        )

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
