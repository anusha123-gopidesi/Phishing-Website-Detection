import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report
from xgboost import XGBClassifier
from features import extract_features
os.makedirs("models", exist_ok=True)
URL_COL, LABEL_COL = "URL", "Label"   # change if your CSV differs
PHISHING_LABEL = "bad"                # value meaning phishing

# 1. Load (sample first so the first run is fast; set SAMPLE=None for all rows)
SAMPLE = 100000
df = pd.read_csv("dataset/phishing_urls.csv")
df = df.drop_duplicates(subset=URL_COL).dropna(subset=[URL_COL, LABEL_COL])
if SAMPLE and len(df) > SAMPLE:
    df = df.sample(SAMPLE, random_state=42)

# 2. Features and labels
X = pd.DataFrame([extract_features(u) for u in df[URL_COL]])
y = (df[LABEL_COL].astype(str).str.lower() == PHISHING_LABEL).astype(int).values
print("Dataset:", X.shape, "| phishing share:", round(y.mean(), 3))

# 3. Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y)

# 4. Models
models = {
    "RandomForest": RandomForestClassifier(n_estimators=200, n_jobs=-1,
                                           class_weight="balanced", random_state=42),
    "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                         scale_pos_weight=3.5, eval_metric="logloss", random_state=42),
}

results = []
for name, model in models.items():
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    results.append({
        "Model": name,
        "Accuracy": accuracy_score(y_test, pred),
        "Precision": precision_score(y_test, pred),
        "Recall": recall_score(y_test, pred),
        "F1": f1_score(y_test, pred),
    })
    print(f"\n{name}\n", classification_report(y_test, pred, target_names=["Legitimate", "Phishing"]))
    joblib.dump(model, f"models/{name.lower()}.pkl")

print(pd.DataFrame(results).round(4).to_string(index=False))
joblib.dump(list(X.columns), "models/feature_names.pkl")