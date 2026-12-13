import re
from urllib.parse import urlparse
import math
from collections import Counter

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update",
                    "bank", "signin", "confirm", "password", "paypal"]
SHORTENERS = ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly", "is.gd"]
RISKY_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".work"]
BRANDS = ["paypal", "google", "amazon", "apple", "microsoft", "facebook",
          "netflix", "sbi", "hdfc", "icici"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in counts.values())


def _brand_in_subdomain(host: str) -> int:
    parts = host.split(".")
    n = 3 if len(parts) >= 3 and parts[-2] in ("co", "com", "ac", "gov", "org", "net") else 2
    prefix = ".".join(parts[:-n])
    return int(any(b in prefix for b in BRANDS))


def _parse(url: str):
    url = str(url).strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url
    try:
        return url, urlparse(url)
    except ValueError:
        # Malformed URLs (e.g. stray "[" or "]") break the parser
        cleaned = url.replace("[", "").replace("]", "")
        return cleaned, urlparse(cleaned)

def _has_port(p) -> int:
    try:
        return int(p.port is not None)
    except ValueError:
        return 1  # an invalid port is itself suspicious

def _extract(url: str) -> dict:
    url, p = _parse(url)
    host = p.netloc.split(":")[0].lower()
    path = p.path

    return {
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special_chars": len(re.findall(r"[^\w\s/:.\-]", url)),
        "num_subdomains": max(host.count(".") - 1, 0),
        "has_at_symbol": int("@" in url),
        "has_ip_address": int(bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host))),
        "uses_https": int(p.scheme == "https"),
        "has_port": _has_port(p),
        "has_double_slash_in_path": int("//" in path),
        "suspicious_word_count": sum(w in url.lower() for w in SUSPICIOUS_WORDS),
        "is_shortener": int(any(s in host for s in SHORTENERS)),
        "risky_tld": int(any(host.endswith(t) for t in RISKY_TLDS)),
        "digit_ratio": sum(c.isdigit() for c in url) / max(len(url), 1),
        "has_query": int(bool(p.query)),
        "num_query_params": len(p.query.split("&")) if p.query else 0,
                "url_entropy": _entropy(url),
        "hostname_digits": sum(c.isdigit() for c in host),
        "hostname_hyphens": host.count("-"),
        "has_percent_encoding": int("%" in url),
        "path_depth": path.count("/"),
        "brand_in_subdomain": _brand_in_subdomain(host),
    }
    
def extract_features(url: str) -> dict:
    try:
        return _extract(url)
    except Exception:
        # Any badly broken URL gets neutral zero values instead of crashing
        return {k: 0 for k in _extract("http://example.com")}

if __name__ == "__main__":
    print(extract_features("http://secure-login-paypal.com.verify-account.xyz/signin?id=1"))