import pandas as pd, joblib, shap
model = joblib.load("models/aegis_xgboost_v2.pkl")
df = pd.read_parquet("dataset/train_clean.parquet")
X = df.drop(columns=["Label", "y"])
sample = X[df["y"] == 1].iloc[[0]]
print("attack probability", model.predict_proba(sample)[0][1])
explainer = shap.TreeExplainer(model)
values = explainer.shap_values(sample)[0]
top = sorted(zip(X.columns, values), key=lambda t: abs(t[1]), reverse=True)[:5]
for name, v in top:
    print(name, round(float(v), 3))
