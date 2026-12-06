from pathlib import Path
from urllib.parse import urlparse
import joblib
import pandas as pd
import shap
from features import extract_features

ROOT = Path(__file__).resolve().parent.parent
_model = joblib.load(ROOT / "models" / "xgboost.pkl")
_names = joblib.load(ROOT / "models" / "feature_names.pkl")
_explainer = shap.TreeExplainer(_model)

READABLE = {
    "url_length": "URL length", "hostname_length": "Domain length",
    "path_length": "Path length", "num_dots": "Number of dots",
    "num_hyphens": "Number of hyphens", "num_underscores": "Number of underscores",
    "num_slashes": "Number of slashes", "num_digits": "Number of digits",
    "num_special_chars": "Special characters", "num_subdomains": "Number of subdomains",
    "has_at_symbol": "Contains @ symbol", "has_ip_address": "Uses an IP address as domain",
    "uses_https": "Uses HTTPS", "has_port": "Contains a port number",
    "has_double_slash_in_path": "Double slash in path",
    "suspicious_word_count": "Suspicious words (login, verify...)",
    "is_shortener": "URL shortener used", "risky_tld": "Risky domain ending",
    "digit_ratio": "Share of digits", "has_query": "Has query parameters",
    "num_query_params": "Number of query parameters",
}

TRUSTED = ["google.com", "youtube.com", "wikipedia.org", "microsoft.com",
           "github.com", "amazon.com", "amazon.in", "linkedin.com",
           "apple.com", "facebook.com", "instagram.com", "x.com",
           "kaggle.com", "stackoverflow.com", "jntua.ac.in"]


def _host(url: str) -> str:
    u = url if "://" in url else "http://" + url
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def is_trusted(url: str) -> bool:
    h = _host(url)
    return any(h == d or h.endswith("." + d) for d in TRUSTED)


def predict_url(url: str) -> dict:
    if is_trusted(url):
        return {
            "phishing_probability": 0.02,
            "risk_level": "Low",
            "reasons": [{
                "feature": "Domain is on the trusted list",
                "value": 1.0,
                "impact": -5.0,
                "direction": "lowers risk",
            }],
        }

    X = pd.DataFrame([extract_features(url)])[_names]
    prob = float(_model.predict_proba(X)[0][1])
    shap_vals = _explainer.shap_values(X)[0]

    top = sorted(zip(_names, shap_vals, X.iloc[0]),
                 key=lambda t: abs(t[1]), reverse=True)[:6]
    reasons = [{
        "feature": READABLE.get(n, n),
        "value": float(v),
        "impact": float(s),
        "direction": "raises risk" if s > 0 else "lowers risk",
    } for n, s, v in top]

    level = "Low" if prob < 0.3 else "Medium" if prob < 0.6 else "High"
    return {"phishing_probability": prob, "risk_level": level, "reasons": reasons}


if __name__ == "__main__":
    print(predict_url("http://secure-login-paypal.com.verify-account.xyz/signin?id=1"))
    print(predict_url("https://accounts.google.com/signin"))