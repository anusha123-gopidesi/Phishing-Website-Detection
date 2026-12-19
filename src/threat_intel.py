import time
from urllib.parse import urlparse

import requests

FEED_URL = "https://openphish.com/feed.txt"
_cache = {"time": 0.0, "ok": False, "urls": set(), "hosts": set()}


def _norm(u: str) -> str:
    return u.strip().lower().rstrip("/")


def _host(u: str) -> str:
    u = u if "://" in u else "http://" + u
    try:
        return (urlparse(u).hostname or "").lower()
    except ValueError:
        return ""


def _load():
    age = time.time() - _cache["time"]
    if age < (6 * 3600 if _cache["ok"] else 300):
        return
    _cache["time"] = time.time()
    try:
        r = requests.get(FEED_URL, timeout=10)
        r.raise_for_status()
        urls = {_norm(x) for x in r.text.splitlines() if x.strip()}
        _cache.update(ok=True, urls=urls, hosts={_host(x) for x in urls})
    except Exception:
        _cache["ok"] = False


def check_url(url: str) -> dict:
    _load()
    if not _cache["ok"]:
        return {"feed_available": False, "listed": False, "match": None, "feed_size": 0}
    exact = _norm(url) in _cache["urls"]
    same_host = _host(url) in _cache["hosts"]
    return {
        "feed_available": True,
        "listed": exact or same_host,
        "match": "exact URL" if exact else ("same domain" if same_host else None),
        "feed_size": len(_cache["urls"]),
    }