import pandas as pd, glob, os
base = r"C:\Users\ammuk\.cache\kagglehub\datasets\dhoogla\cicddos2019\versions\3"
for f in sorted(glob.glob(base + "/*.parquet")):
    df = pd.read_parquet(f, columns=["Label"])
    print(os.path.basename(f), df.shape[0], df["Label"].value_counts().to_dict())
