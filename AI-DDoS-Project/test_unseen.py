import pandas as pd, glob, numpy as np, os
from xgboost import XGBClassifier
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

train = pd.read_parquet("dataset/train_clean.parquet")
X = train.drop(columns=["Label", "y"]); y = train["y"]
model = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, n_jobs=-1, eval_metric="logloss")
model.fit(X, y)
base = r"C:\Users\ammuk\.cache\kagglehub\datasets\dhoogla\cicddos2019\versions\3"
for f in sorted(glob.glob(base + "/*-testing.parquet")):
    df = pd.read_parquet(f).replace([np.inf, -np.inf], np.nan).dropna()
    yt = (df["Label"] != "Benign").astype(int)
    p = model.predict(df[X.columns])
    tn, fp, fn, tp = confusion_matrix(yt, p, labels=[0, 1]).ravel()
    print(os.path.basename(f), "recall", round(recall_score(yt, p, zero_division=0), 4),
          "f1", round(f1_score(yt, p, zero_division=0), 4),
          "fpr", round(fp / max(fp + tn, 1), 4))
