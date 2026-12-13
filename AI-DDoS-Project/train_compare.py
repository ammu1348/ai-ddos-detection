import pandas as pd, time
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from xgboost import XGBClassifier

df = pd.read_parquet("dataset/train_clean.parquet")
X = df.drop(columns=["Label", "y"]); y = df["y"]
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
models = {
 "Logistic": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
 "RandomForest": RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42),
 "XGBoost": XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, n_jobs=-1, eval_metric="logloss"),
}
for name, m in models.items():
    t = time.time(); m.fit(Xtr, ytr); fit_s = time.time() - t
    t = time.time(); p = m.predict(Xte); pred_s = time.time() - t
    tn, fp, fn, tp = confusion_matrix(yte, p).ravel()
    print(name, "precision", round(precision_score(yte, p), 4),
          "recall", round(recall_score(yte, p), 4),
          "f1", round(f1_score(yte, p), 4),
          "fpr", round(fp / (fp + tn), 4),
          "fit_s", round(fit_s, 1), "pred_s", round(pred_s, 2))
