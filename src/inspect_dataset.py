from pathlib import Path
import pandas as pd
import numpy as np

from .config import RAW_DIR

CHUNK_SIZE = 100_000


def inspect_file(file_path):
    print("\n" + "=" * 75)
    print(f"FILE: {file_path.name}")
    print("=" * 75)

    total_rows = 0
    missing_values = None
    label_counts = {}

    for chunk in pd.read_csv(
        file_path,
        chunksize=CHUNK_SIZE,
        low_memory=False,
        encoding="latin1"
    ):
        # Remove spaces around column names.
        chunk.columns = chunk.columns.str.strip()

        total_rows += len(chunk)

        # Find the target label column.
        label_column = "Label"

        if label_column not in chunk.columns:
            raise ValueError(
                f"'Label' column not found in {file_path.name}. "
                f"Available columns: {list(chunk.columns)}"
            )

        # Count missing values.
        current_missing = chunk.isna().sum()

        if missing_values is None:
            missing_values = current_missing
        else:
            missing_values = missing_values.add(
                current_missing,
                fill_value=0
            )

        # Count each traffic label.
        labels = (
            chunk[label_column]
            .astype("string")
            .str.strip()
            .fillna("MISSING_LABEL")
        )

        counts = labels.value_counts()

        for label, count in counts.items():
            label_counts[label] = (
                label_counts.get(label, 0) + int(count)
            )

    print(f"Total rows: {total_rows:,}")

    print("\nTraffic labels:")
    for label, count in sorted(label_counts.items()):
        print(f"  {label}: {count:,}")

    print("\nColumns with missing values:")
    if missing_values is not None:
        missing_values = missing_values[missing_values > 0]
        print(missing_values.sort_values(ascending=False).head(20))

    # Read only the header to show the feature names.
    columns = pd.read_csv(file_path, nrows=0).columns
    print("\nNumber of columns:", len(columns))
    print("\nColumn names:")
    for column in columns:
        print(" ", column)


def main():
    if not RAW_DIR.exists():
        raise FileNotFoundError(
            f"Dataset folder not found: {RAW_DIR}"
        )

    csv_files = sorted(RAW_DIR.glob("*.csv"))

    if not csv_files:
        raise FileNotFoundError(
            "No CSV files found. Check data/raw/CICIDS2017/"
        )

    print(f"Found {len(csv_files)} CSV files.")

    for file_path in csv_files:
        inspect_file(file_path)


if __name__ == "__main__":
    main()
