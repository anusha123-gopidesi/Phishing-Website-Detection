import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update",
                    "bank", "signin", "confirm", "password", "paypal"]
SHORTENERS = ["bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly", "is.gd"]
RISKY_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".work"]


def _parse(url: str):
    url = str(url).strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url
    return url, urlparse(url)


def extract_features(url: str) -> dict:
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
        "has_port": int(bool(p.port)),
        "has_double_slash_in_path": int("//" in path),
        "suspicious_word_count": sum(w in url.lower() for w in SUSPICIOUS_WORDS),
        "is_shortener": int(any(s in host for s in SHORTENERS)),
        "risky_tld": int(any(host.endswith(t) for t in RISKY_TLDS)),
        "digit_ratio": sum(c.isdigit() for c in url) / max(len(url), 1),
        "has_query": int(bool(p.query)),
        "num_query_params": len(p.query.split("&")) if p.query else 0,
    }


if __name__ == "__main__":
    print(extract_features("http://secure-login-paypal.com.verify-account.xyz/signin?id=1"))