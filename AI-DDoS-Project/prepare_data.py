import pandas as pd, glob, numpy as np
base = r"C:\Users\ammuk\.cache\kagglehub\datasets\dhoogla\cicddos2019\versions\3"
files = glob.glob(base + "/*-training.parquet")
df = pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
print("merged", df.shape)
df = df.drop_duplicates()
df = df.replace([np.inf, -np.inf], np.nan).dropna()
df["y"] = (df["Label"] != "Benign").astype(int)
print(df["y"].value_counts().to_dict())
df.to_parquet("dataset/train_clean.parquet")
print("saved dataset/train_clean.parquet", df.shape)
