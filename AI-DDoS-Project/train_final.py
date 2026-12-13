import pandas as pd, json, joblib
from xgboost import XGBClassifier
train = pd.read_parquet("dataset/train_clean.parquet")
X = train.drop(columns=["Label", "y"]); y = train["y"]
model = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, n_jobs=-1, eval_metric="logloss")
model.fit(X, y)
joblib.dump(model, "models/aegis_xgboost_v2.pkl")
json.dump({"features": X.columns.tolist(), "train_rows": int(len(train))},
          open("models/aegis_features.json", "w"), indent=2)
print("saved model + features", len(X.columns))
