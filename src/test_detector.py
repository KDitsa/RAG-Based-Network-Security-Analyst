import pandas as pd

from src.detector import Detector
from src.config import PROCESSED_DATA_PATH

detector = Detector()

df = pd.read_csv(PROCESSED_DATA_PATH, low_memory=False)

# Test one benign flow and one attack flow.
samples = [
    ("BENIGN", df[df["Binary_Label"] == 0].iloc[0]),
    ("ATTACK", df[df["Binary_Label"] == 1].iloc[0]),
]

excluded_columns = [
    "Label",
    "Attack_Category",
    "Binary_Label",
    "Source_File",
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
]

for expected_label, sample in samples:

    event = sample.drop(
        labels=excluded_columns,
        errors="ignore",
    ).to_dict()

    result = detector.predict(event)

    print(f"\nExpected class: {expected_label}")
    print("Detector output:")
    print(result)
