import hashlib
import os
import secrets
from datetime import datetime, timezone

from pymongo import MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError

MONGO_URL = os.environ.get("MONGODB_URL", "").strip()
if not MONGO_URL:
    raise RuntimeError("Set the MONGODB_URL environment variable first")

_client = MongoClient(MONGO_URL, serverSelectionTimeoutMS=10000)
_db = _client[os.environ.get("MONGODB_DB", "phishguard")]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _next_id(name):
    doc = _db.counters.find_one_and_update(
        {"_id": name}, {"$inc": {"seq": 1}},
        upsert=True, return_document=ReturnDocument.AFTER)
    return doc["seq"]


def init_db():
    _db.users.create_index("email", unique=True)
    _db.sessions.create_index("token", unique=True)
    _db.scans.create_index([("user_id", 1), ("id", -1)])
    _db.alerts.create_index([("user_id", 1), ("id", -1)])


def init_alerts():
    pass  # kept so main.py needs no change


def _hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def create_user(name, email, password):
    salt = secrets.token_hex(16)
    uid = _next_id("users")
    try:
        _db.users.insert_one({"id": uid, "name": name, "email": email,
                              "salt": salt, "pw_hash": _hash(password, salt)})
    except DuplicateKeyError:
        return None
    return uid


def check_login(email, password):
    row = _db.users.find_one({"email": email}, {"_id": 0})
    if row and secrets.compare_digest(row["pw_hash"], _hash(password, row["salt"])):
        return row
    return None


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    _db.sessions.insert_one({"token": token, "user_id": user_id})
    return token


def user_from_token(token):
    s = _db.sessions.find_one({"token": token})
    if not s:
        return None
    return _db.users.find_one({"id": s["user_id"]},
                              {"_id": 0, "id": 1, "name": 1, "email": 1})


def add_scan(user_id, url, risk_level, score):
    _db.scans.insert_one({"id": _next_id("scans"), "user_id": user_id, "url": url,
                          "risk_level": risk_level, "score": score,
                          "created_at": _now()})


def list_scans(user_id, limit=50):
    return list(_db.scans.find(
        {"user_id": user_id},
        {"_id": 0, "url": 1, "risk_level": 1, "score": 1, "created_at": 1}
    ).sort("id", -1).limit(limit))


def add_alert(user_id, url, score):
    _db.alerts.insert_one({"id": _next_id("alerts"), "user_id": user_id, "url": url,
                           "score": score, "status": "open", "created_at": _now()})


def list_alerts(user_id, limit=50):
    return list(_db.alerts.find(
        {"user_id": user_id},
        {"_id": 0, "id": 1, "url": 1, "score": 1, "status": 1, "created_at": 1}
    ).sort("id", -1).limit(limit))


def set_alert_status(user_id, alert_id, status):
    _db.alerts.update_one({"id": alert_id, "user_id": user_id},
                          {"$set": {"status": status}})


def analytics(user_id):
    by_risk = {r["_id"]: r["c"] for r in _db.scans.aggregate(
        [{"$group": {"_id": "$risk_level", "c": {"$sum": 1}}}])}
    per_day = [{"day": r["_id"], "c": r["c"]} for r in _db.scans.aggregate([
        {"$group": {"_id": {"$substr": ["$created_at", 0, 10]}, "c": {"$sum": 1}}},
        {"$sort": {"_id": -1}}, {"$limit": 7}])]
    return {
        "users": _db.users.count_documents({}),
        "total_scans": _db.scans.count_documents({}),
        "my_scans": _db.scans.count_documents({"user_id": user_id}),
        "my_open_alerts": _db.alerts.count_documents(
            {"user_id": user_id, "status": "open"}),
        "by_risk": by_risk,
        "per_day": per_day,
        "my_recent_high": list(_db.scans.find(
            {"user_id": user_id, "risk_level": "High"},
            {"_id": 0, "url": 1, "score": 1}).sort("id", -1).limit(5)),
    }
    def get_user(user_id):
    return _db.users.find_one({"id": user_id}, {"_id": 0, "id": 1, "name": 1, "email": 1})


def profile_stats(user_id):
    return {
        "scans": _db.scans.count_documents({"user_id": user_id}),
        "high": _db.scans.count_documents({"user_id": user_id, "risk_level": "High"}),
        "open_alerts": _db.alerts.count_documents({"user_id": user_id, "status": "open"}),
    }


def update_name(user_id, name):
    _db.users.update_one({"id": user_id}, {"$set": {"name": name}})


def change_password(user_id, old_password, new_password):
    row = _db.users.find_one({"id": user_id}, {"_id": 0})
    if not row or not secrets.compare_digest(row["pw_hash"], _hash(old_password, row["salt"])):
        return False
    salt = secrets.token_hex(16)
    _db.users.update_one({"id": user_id},
                         {"$set": {"salt": salt, "pw_hash": _hash(new_password, salt)}})
    return True


def clear_history(user_id):
    _db.scans.delete_many({"user_id": user_id})
    _db.alerts.delete_many({"user_id": user_id})


def delete_user(user_id):
    clear_history(user_id)
    _db.sessions.delete_many({"user_id": user_id})
    _db.users.delete_one({"id": user_id})