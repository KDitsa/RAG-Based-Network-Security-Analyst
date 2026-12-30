"""Run from the project root: python -m src.create_dashboard_test_csv"""
import joblib
import pandas as pd

from .config import ARTIFACT_DIR, PROCESSED_DATA_PATH

# label -> number of rows to take
WANTED = {"BENIGN": 5, "DDoS": 5, "PortScan": 5, "FTP-Patator": 3, "DoS Hulk": 3}
METADATA = ["Flow ID", "Source IP", "Source Port", "Destination IP",
            "Destination Port", "Protocol", "Timestamp", "Label"]
OUTPUT = "sentinel_dashboard_test.csv"


def main():
    features = joblib.load(ARTIFACT_DIR / "autoencoder.joblib")["features"]
    columns = list(dict.fromkeys(METADATA + features))   # no repeated columns

    picked = {label: [] for label in WANTED}
    for chunk in pd.read_csv(PROCESSED_DATA_PATH, usecols=columns,
                             chunksize=200_000, low_memory=False):
        chunk = chunk.dropna()
        for label, n in WANTED.items():
            have = sum(len(part) for part in picked[label])
            if have < n:
                picked[label].append(chunk[chunk["Label"] == label].head(n - have))
        if all(sum(map(len, picked[l])) >= n for l, n in WANTED.items()):
            break

    out = pd.concat([part for parts in picked.values() for part in parts])
    out[columns].to_csv(OUTPUT, index=False)
    print(f"Saved {OUTPUT}: {len(out)} rows, {len(features)} features")
    print(out["Label"].value_counts())


if __name__ == "__main__":
    main()