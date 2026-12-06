from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import shap
from sklearn.model_selection import train_test_split
from sklearn.metrics import ConfusionMatrixDisplay, RocCurveDisplay
from features import extract_features

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)

URL_COL, LABEL_COL, PHISHING_LABEL = "URL", "Label", "bad"
SAMPLE = 100000  # keep the same as train.py

# Rebuild the same test split that train.py used
df = pd.read_csv(ROOT / "dataset" / "phishing_urls.csv")
df = df.drop_duplicates(subset=URL_COL).dropna(subset=[URL_COL, LABEL_COL])
if SAMPLE and len(df) > SAMPLE:
    df = df.sample(SAMPLE, random_state=42)

names = joblib.load(ROOT / "models" / "feature_names.pkl")
X = pd.DataFrame([extract_features(u) for u in df[URL_COL]])[names]
y = (df[LABEL_COL].astype(str).str.lower() == PHISHING_LABEL).astype(int).values
_, X_test, _, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y)

models = {
    "RandomForest": joblib.load(ROOT / "models" / "randomforest.pkl"),
    "XGBoost": joblib.load(ROOT / "models" / "xgboost.pkl"),
}

# 1. Confusion matrices
for name, model in models.items():
    fig, ax = plt.subplots(figsize=(5, 4))
    ConfusionMatrixDisplay.from_estimator(
        model, X_test, y_test, display_labels=["Legitimate", "Phishing"],
        cmap="Blues", ax=ax)
    ax.set_title(f"Confusion Matrix: {name}")
    fig.tight_layout()
    fig.savefig(OUT / f"confusion_matrix_{name.lower()}.png", dpi=150)
    plt.close(fig)

# 2. ROC curves (both models on one plot)
fig, ax = plt.subplots(figsize=(6, 5))
for name, model in models.items():
    RocCurveDisplay.from_estimator(model, X_test, y_test, ax=ax, name=name)
ax.plot([0, 1], [0, 1], "k--", label="Random guess")
ax.set_title("ROC Curve Comparison")
ax.legend()
fig.tight_layout()
fig.savefig(OUT / "roc_curve.png", dpi=150)
plt.close(fig)

# 3. Random Forest feature importance
rf = models["RandomForest"]
imp = pd.Series(rf.feature_importances_, index=names).sort_values()
fig, ax = plt.subplots(figsize=(7, 6))
imp.plot.barh(ax=ax, color="steelblue")
ax.set_title("Feature Importance: Random Forest")
fig.tight_layout()
fig.savefig(OUT / "feature_importance_rf.png", dpi=150)
plt.close(fig)

# 4. SHAP summary plot for XGBoost
sample = X_test.sample(min(2000, len(X_test)), random_state=42)
explainer = shap.TreeExplainer(models["XGBoost"])
shap_values = explainer.shap_values(sample)
plt.figure()
shap.summary_plot(shap_values, sample, show=False)
plt.tight_layout()
plt.savefig(OUT / "shap_summary_xgboost.png", dpi=150, bbox_inches="tight")
plt.close()

print("Saved figures to", OUT)