import os
import glob
import gc

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from .config import RAW_DIR, PROCESSED_DIR, NON_FEATURES


# CONFIGURATION
OUTPUT_FILE = os.path.join(PROCESSED_DIR, "cicids2017_processed.csv")

CHUNK_SIZE = 100_000
PLOT_SAMPLE_SIZE = 100_000
RANDOM_STATE = 42

os.makedirs(PROCESSED_DIR, exist_ok=True)


def title(text):
    print("\n" + "=" * 70)
    print(text)
    print("=" * 70)


def save_plot(name):
    plt.tight_layout()
    plt.savefig(
        os.path.join(PROCESSED_DIR, name),
        dpi=150
    )
    plt.close()


def normalize_label(value):
    """
    Normalize known CIC-IDS2017 label variants.
    Preserve attack meaning; do not remove arbitrary characters.
    """

    if pd.isna(value):
        return np.nan

    label = str(value).strip()
    label = " ".join(label.split())

    # Normalize the known Web Attack replacement-character variants.
    label = label.replace("ï¿½", "-").replace("\ufffd", "-")
    label = label.replace("–", "-")
    label = label.replace("—", "-")

    label = " ".join(label.split())

    return label


def attack_category(label):
    """
    Group original labels into broader attack families.
    """

    if label == "BENIGN":
        return "Benign"

    if label == "DDoS":
        return "DDoS"

    if label.startswith("DoS"):
        return "DoS"

    if label.startswith("Web Attack"):
        return "Web Attack"

    if label.endswith("Patator"):
        return "Brute Force"

    if label == "PortScan":
        return "PortScan"

    if label == "Bot":
        return "Bot"

    if label == "Infiltration":
        return "Infiltration"

    if label == "Heartbleed":
        return "Heartbleed"

    return "Other"


# 1. LOAD AND COMBINE RAW FILES

title("1. LOADING RAW DATA")

files = sorted(
    glob.glob(os.path.join(RAW_DIR, "*.csv"))
)

if not files:
    raise FileNotFoundError(
        f"No CSV files found in {RAW_DIR}"
    )

if len(files) != 8:
    print(
        f"WARNING: Expected 8 CSV files, found {len(files)}"
    )

frames = []

for path in files:

    print(f"Reading: {os.path.basename(path)}")

    part = pd.read_csv(
        path,
        encoding="latin1",
        low_memory=False
    )

    part.columns = part.columns.astype(str).str.strip()

    required_metadata = [
        "Flow ID",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Destination Port",
        "Protocol",
        "Timestamp",
        "Label",
    ]

    missing = [
        col for col in required_metadata
        if col not in part.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required columns in {os.path.basename(path)}: {missing}"
        )

    # Remove only the known duplicate header if it exists
    # and is genuinely identical to the original column.
    duplicate_column = "Fwd Header Length.1"
    original_column = "Fwd Header Length"

    if (
        duplicate_column in part.columns
        and original_column in part.columns
        and part[duplicate_column].equals(part[original_column])
    ):
        part = part.drop(columns=[duplicate_column])

    part["Source_File"] = os.path.basename(path)

    frames.append(part)

    print(f"  Rows: {len(part):,}")

df = pd.concat(
    frames,
    ignore_index=True
)

del frames
gc.collect()

print("\nCombined dataset shape:", df.shape)


# 2. CLEAN LABELS AND CREATE TARGETS

title("2. LABEL PROCESSING")

df["Label"] = df["Label"].apply(normalize_label)

# Remove only rows with missing or empty labels.
before = len(df)

df = df.dropna(subset=["Label"])

df = df[df["Label"] != ""].copy()

print(
    "Rows removed due to missing labels:",
    f"{before - len(df):,}"
)

ts = pd.to_datetime(df["Timestamp"], dayfirst=True, format="mixed")
# Afternoon hours are written without AM/PM in this dataset.
ts = ts.where(ts.dt.hour >= 8, ts + pd.Timedelta(hours=12))
df["Timestamp"] = ts.dt.strftime("%Y-%m-%dT%H:%M:%S")

# Preserve the original attack class in Label.

# Binary target:
# 0 = Benign
# 1 = Attack

df["Binary_Label"] = (
    df["Label"] != "BENIGN"
).astype("int8")

# Broader attack-family classification.

df["Attack_Category"] = df["Label"].map(
    attack_category
)

print("\nOriginal attack labels:")
print(df["Label"].value_counts())

print("\nBinary target distribution:")
print(df["Binary_Label"].value_counts())

print("\nAttack categories:")
print(df["Attack_Category"].value_counts())


# 3. LABEL DISTRIBUTION BY SOURCE FILE

title("3. CAPTURE FILE ANALYSIS")

per_file = pd.crosstab(
    df["Source_File"],
    df["Label"]
)

print(per_file)

# Save as an EDA report, not another dataset.
per_file.to_csv(
    os.path.join(
        PROCESSED_DIR,
        "labels_per_file.csv"
    )
)

print(
    "\nThis report helps identify capture-specific "
    "class imbalance."
)


# 4. DATA QUALITY ANALYSIS

title("4. DATA QUALITY")

# Identify numeric feature columns.
numeric_columns = df.select_dtypes(
    include=np.number
).columns.tolist()

# Check infinite values.
infinite_counts = np.isinf(
    df[numeric_columns]
).sum()

print("\nInfinite values:")

print(
    infinite_counts[infinite_counts > 0]
)

# Convert infinite values to missing values.
df[numeric_columns] = df[numeric_columns].replace(
    [np.inf, -np.inf],
    np.nan
)

# Missing-value report.
missing_counts = df.isna().sum()

missing_counts = missing_counts[
    missing_counts > 0
].sort_values(ascending=False)

print("\nMissing values:")

print(missing_counts)

missing_counts.to_csv(
    os.path.join(
        PROCESSED_DIR,
        "missing_values.csv"
    )
)

# Negative numeric values.
negative_counts = (
    df[numeric_columns] < 0
).sum()

print("\nNegative values (reported, not removed):")

print(
    negative_counts[negative_counts > 0]
)


# 5. DUPLICATE ANALYSIS

title("5. DUPLICATE ANALYSIS")

# Exact duplicate records, excluding Source_File.
# This detects repeated content even if it appears
# in different capture files.

comparison_columns = [
    c for c in df.columns if c not in NON_FEATURES
] + ["Label"]

exact_duplicate_mask = df.duplicated(
    subset=comparison_columns,
    keep="first"
)

exact_duplicate_count = int(
    exact_duplicate_mask.sum()
)

print(
    "Exact duplicate records:",
    f"{exact_duplicate_count:,}"
)

# Check whether identical feature values have conflicting labels.
metadata_columns = NON_FEATURES

feature_columns = [
    column
    for column in df.select_dtypes(include=np.number).columns
    if column not in metadata_columns
]

conflicting = df.duplicated(
    subset=feature_columns,
    keep=False
)

conflict_rows = df.loc[conflicting]

conflicting_label_rows = (
    conflict_rows.groupby(feature_columns, dropna=False)["Label"]
    .nunique()
    .gt(1)
    .sum()
)

print(
    "Feature groups with conflicting labels:",
    f"{int(conflicting_label_rows):,}"
)

# Remove exact duplicates only.
# Preserve records with identical features but different labels.
df = df.loc[~exact_duplicate_mask].copy()

print(
    "Records remaining after exact duplicate removal:",
    f"{len(df):,}"
)


# 6. CONSTANT FEATURE ANALYSIS

title("6. CONSTANT FEATURES")

constant_columns = [
    column
    for column in feature_columns
    if df[column].nunique(dropna=False) <= 1
]

print("Constant feature columns:", constant_columns)

if constant_columns:
    df = df.drop(columns=constant_columns)

    feature_columns = [
        column
        for column in feature_columns
        if column not in constant_columns
    ]


# 7. CLASS DISTRIBUTION REPORTS

title("7. CLASS DISTRIBUTION")

label_counts = df["Label"].value_counts()

label_summary = pd.DataFrame({
    "Count": label_counts,
    "Percentage": (
        label_counts / len(df) * 100
    )
})

print(label_summary)

label_summary.to_csv(
    os.path.join(
        PROCESSED_DIR,
        "label_counts.csv"
    )
)

category_counts = df["Attack_Category"].value_counts()

print("\nAttack category distribution:")
print(category_counts)

binary_counts = df["Binary_Label"].value_counts()

print("\nBinary classification distribution:")
print(binary_counts)


# 8. FEATURE STATISTICS AND SKEWNESS

title("8. FEATURE STATISTICS")

feature_columns = [
    column
    for column in df.select_dtypes(include=np.number).columns
    if column not in ["Binary_Label"]
]

stats = df[feature_columns].describe().T

stats["skew"] = df[feature_columns].skew()

print(stats.head(20))

stats.to_csv(
    os.path.join(
        PROCESSED_DIR,
        "feature_statistics.csv"
    )
)


# 9. PLOTS

title("9. GENERATING EDA PLOTS")

sns.set_theme(style="whitegrid")

# A sample for plotting only.
sample = df.sample(
    n=min(PLOT_SAMPLE_SIZE, len(df)),
    random_state=RANDOM_STATE
)

# 9.1 Original label distribution.

counts = df["Label"].value_counts()

plt.figure(figsize=(12, 7))

sns.barplot(
    x=counts.values,
    y=counts.index
)

plt.xscale("log")
plt.xlabel("Number of records (log scale)")
plt.title("CIC-IDS2017 Traffic Label Distribution")

save_plot("label_distribution.png")


# 9.2 Attack category distribution.

counts = df["Attack_Category"].value_counts()

plt.figure(figsize=(10, 6))

sns.barplot(
    x=counts.values,
    y=counts.index
)

plt.xscale("log")
plt.xlabel("Number of records (log scale)")
plt.title("Attack Category Distribution")

save_plot("category_distribution.png")


# 9.3 Binary class distribution.

counts = df["Binary_Label"].value_counts().sort_index()

plt.figure(figsize=(6, 6))

plt.pie(
    counts.values,
    labels=["Benign", "Attack"],
    autopct="%1.1f%%"
)

plt.title("Benign vs Attack")

save_plot("binary_distribution.png")


# 9.4 Feature correlation.

sample_features = sample[feature_columns]

corr = sample_features.corr()

plt.figure(figsize=(22, 18))

sns.heatmap(
    corr,
    cmap="coolwarm",
    center=0
)

plt.title("Feature Correlation Heatmap")

save_plot("correlation_heatmap.png")

upper = corr.abs().where(
    np.triu(
        np.ones(corr.shape, dtype=bool),
        k=1
    )
)

pairs = (
    upper.stack()
    .sort_values(ascending=False)
)

high_correlations = pairs[pairs > 0.95]

high_correlations.to_csv(
    os.path.join(
        PROCESSED_DIR,
        "high_correlation_pairs.csv"
    )
)

print(
    "Feature pairs with correlation > 0.95:",
    len(high_correlations)
)


# 9.5 Feature distributions by attack category.

key_features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "Flow IAT Mean"
]

available_features = [
    column
    for column in key_features
    if column in sample.columns
]

fig, axes = plt.subplots(
    len(available_features),
    1,
    figsize=(14, 5 * len(available_features))
)

if len(available_features) == 1:
    axes = [axes]

for ax, column in zip(axes, available_features):

    sns.boxplot(
        data=sample,
        x=column,
        y="Attack_Category",
        ax=ax,
        showfliers=False
    )

    ax.set_title(f"{column} by attack category")

save_plot("feature_boxplots.png")


# 9.6 Most common destination ports in attack traffic.

if "Destination Port" in df.columns:

    attack_ports = (
        df.loc[
            df["Binary_Label"] == 1,
            "Destination Port"
        ]
        .value_counts()
        .head(15)
    )

    plt.figure(figsize=(12, 6))

    sns.barplot(
        x=attack_ports.index.astype(str),
        y=attack_ports.values
    )

    plt.yscale("log")
    plt.xlabel("Destination Port")
    plt.ylabel("Attack records (log scale)")
    plt.title("Most Common Destination Ports in Attack Traffic")

    save_plot("attack_ports.png")


# 10. SAVE ONE FINAL PROCESSED CSV

title("10. SAVING FINAL PROCESSED DATASET")

df = df.reset_index(drop=True)

df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("\nFINAL DATASET SAVED")

print("File:", OUTPUT_FILE)
print("Shape:", df.shape)
print("Records:", f"{len(df):,}")

print("\nEDA reports and plots saved in:")
print(PROCESSED_DIR)

print("\nPREPROCESSING AND EDA COMPLETE")
