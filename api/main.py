import sys
import threading
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(ROOT / "src"))
from predict import predict_url
from features import extract_features
from threat_intel import check_url
from api import auth_db

auth_db.init_db()
auth_db.init_alerts()

# warm up the model and the phishing list in the background when the server starts
threading.Thread(target=lambda: predict_url("http://example.com/login"), daemon=True).start()
threading.Thread(target=lambda: check_url("http://example.com"), daemon=True).start()

app = FastAPI(title="Phishing Detection API")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

FIG = ROOT / "docs" / "figures"
if FIG.exists():
    app.mount("/figures", StaticFiles(directory=FIG), name="figures")

MODEL_RESULTS = [
    {"name": "Random Forest (27 features)", "accuracy": 90.5, "precision": 77.8, "recall": 80.7, "f1": 79.2},
    {"name": "XGBoost weighted (27 features, used in app)", "accuracy": 88.8, "precision": 70.8, "recall": 85.1, "f1": 77.3},
    {"name": "Random Forest (21 features)", "accuracy": 89.7, "precision": 75.3, "recall": 80.3, "f1": 77.7},
    {"name": "XGBoost weighted (21 features)", "accuracy": 87.9, "precision": 68.9, "recall": 84.1, "f1": 75.8},
    {"name": "XGBoost default (21 features)", "accuracy": 90.9, "precision": 88.9, "recall": 67.6, "f1": 76.8},
]

# (medium from, high from)
LEVELS = {"strict": (0.15, 0.40), "balanced": (0.30, 0.60), "relaxed": (0.45, 0.75)}


def apply_sensitivity(result, sensitivity):
    med, high = LEVELS.get((sensitivity or "balanced").lower(), LEVELS["balanced"])
    p = result["phishing_probability"]
    result["risk_level"] = "High" if p >= high else "Medium" if p >= med else "Low"
    return result


class RegisterReq(BaseModel):
    name: str
    email: str
    password: str


class LoginReq(BaseModel):
    email: str
    password: str


class UrlReq(BaseModel):
    url: str
    sensitivity: str = "balanced"


class BulkReq(BaseModel):
    urls: list[str]
    sensitivity: str = "balanced"


class StatusReq(BaseModel):
    status: str


class NameReq(BaseModel):
    name: str


class PasswordReq(BaseModel):
    old_password: str
    new_password: str


def current_user(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Please log in")
    user = auth_db.user_from_token(authorization[7:])
    if not user:
        raise HTTPException(status_code=401, detail="Session expired, please log in again")
    return user


def clean_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="Please enter a URL")
    if len(url) > 2000:
        raise HTTPException(status_code=400, detail="URL is too long")
    return url


def run_scan(user, url, sensitivity="balanced"):
    result = apply_sensitivity(predict_url(url), sensitivity)
    auth_db.add_scan(user["id"], url, result["risk_level"],
                     result["phishing_probability"])
    if result["risk_level"] == "High":
        auth_db.add_alert(user["id"], url, result["phishing_probability"])
    return result


@app.get("/")
def health():
    return {"status": "ok", "service": "phishing-detection-api"}


@app.post("/register")
def register(req: RegisterReq):
    name, email = req.name.strip(), req.email.strip().lower()
    if not name:
        raise HTTPException(status_code=400, detail="Please enter your name")
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email")
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    user_id = auth_db.create_user(name, email, req.password)
    if user_id is None:
        raise HTTPException(status_code=409, detail="This email is already registered")
    return {"token": auth_db.create_session(user_id), "name": name}


@app.post("/login")
def login(req: LoginReq):
    user = auth_db.check_login(req.email.strip().lower(), req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Wrong email or password")
    return {"token": auth_db.create_session(user["id"]), "name": user["name"]}


@app.post("/predict")
def predict(req: UrlReq, user=Depends(current_user)):
    return run_scan(user, clean_url(req.url), req.sensitivity)


@app.post("/analyze")
def analyze(req: UrlReq, user=Depends(current_user)):
    # same analysis as a scan, but nothing is saved
    return apply_sensitivity(predict_url(clean_url(req.url)), req.sensitivity)


@app.post("/features")
def features(req: UrlReq, user=Depends(current_user)):
    return extract_features(clean_url(req.url))


@app.post("/threat")
def threat(req: UrlReq, user=Depends(current_user)):
    return check_url(clean_url(req.url))


@app.post("/bulk")
def bulk(req: BulkReq, user=Depends(current_user)):
    seen, urls = set(), []
    for u in req.urls:
        u = u.strip()
        if u and len(u) <= 2000 and u not in seen:
            seen.add(u)
            urls.append(u)
    urls = urls[:50]
    if not urls:
        raise HTTPException(status_code=400, detail="Please enter at least one URL")
    rows = []
    for u in urls:
        r = run_scan(user, u, req.sensitivity)
        rows.append({"url": u, "risk_level": r["risk_level"],
                     "score": r["phishing_probability"]})
    summary = {k: sum(1 for x in rows if x["risk_level"] == k)
               for k in ("High", "Medium", "Low")}
    return {"count": len(rows), "summary": summary, "results": rows}


@app.get("/history")
def history(user=Depends(current_user)):
    return auth_db.list_scans(user["id"], 100)


@app.get("/alerts")
def alerts(user=Depends(current_user)):
    return auth_db.list_alerts(user["id"])


@app.post("/alerts/{alert_id}/status")
def alert_status(alert_id: int, req: StatusReq, user=Depends(current_user)):
    if req.status not in ("open", "closed"):
        raise HTTPException(status_code=400, detail="Invalid status")
    auth_db.set_alert_status(user["id"], alert_id, req.status)
    return {"ok": True}


@app.get("/models")
def models(user=Depends(current_user)):
    return {"models": MODEL_RESULTS}


@app.get("/analytics")
def analytics(user=Depends(current_user)):
    return auth_db.analytics(user["id"])


@app.get("/me")
def me(user=Depends(current_user)):
    return {**auth_db.get_user(user["id"]), **auth_db.profile_stats(user["id"])}


@app.post("/me/name")
def me_name(req: NameReq, user=Depends(current_user)):
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Please enter your name")
    auth_db.update_name(user["id"], name)
    return {"name": name}


@app.post("/me/password")
def me_password(req: PasswordReq, user=Depends(current_user)):
    if len(req.new_password) < 6:
        raise HTTPException(status_code=400, detail="New password must be at least 6 characters")
    if not auth_db.change_password(user["id"], req.old_password, req.new_password):
        raise HTTPException(status_code=400, detail="Current password is wrong")
    return {"ok": True}


@app.post("/me/clear-history")
def me_clear(user=Depends(current_user)):
    auth_db.clear_history(user["id"])
    return {"ok": True}


@app.post("/me/delete")
def me_delete(user=Depends(current_user)):
    auth_db.delete_user(user["id"])
    return {"ok": True}