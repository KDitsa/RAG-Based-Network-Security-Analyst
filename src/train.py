import argparse
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    average_precision_score,
    confusion_matrix,
    classification_report,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .config import DATA_DIR, ARTIFACT_DIR, NON_FEATURES

warnings.filterwarnings("ignore")

RANDOM_STATE = 42

DATA_PATH = DATA_DIR / "processed" / "cicids2017_processed.csv"

BENIGN_TRAIN_LIMIT = 300_000

AUTOENCODER_TRAIN_LIMIT = 50_000
AUTOENCODER_THRESHOLD_PERCENTILE = 95

ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)


def prepare_features(data, feature_columns):
    X = data[feature_columns].copy()

    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    return X


def evaluate_model(name, y_true, predictions, probabilities):
    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    fpr = fp / (fp + tn) if (fp + tn) else 0

    try:
        pr_auc = average_precision_score(y_true, probabilities)
    except ValueError:
        pr_auc = float("nan")

    results = {
        "Model": name,
        "Accuracy": accuracy_score(y_true, predictions),
        "Precision": precision_score(
            y_true, predictions, zero_division=0
        ),
        "Recall": recall_score(
            y_true, predictions, zero_division=0
        ),
        "F1": f1_score(
            y_true, predictions, zero_division=0
        ),
        "PR_AUC": pr_auc,
        "FPR": fpr,
    }

    print(f"\n========== {name} ==========")

    for metric, value in results.items():
        if metric != "Model":
            print(f"{metric}: {value:.4f}")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_true, predictions, labels=[0, 1]))

    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default=str(DATA_PATH))
    args = parser.parse_args()

    print("Loading CIC-IDS2017 dataset...")

    df = pd.read_csv(args.data, low_memory=False)

    required = {"Label", "Binary_Label"}

    if not required.issubset(df.columns):
        raise ValueError(
            "Dataset must contain Label and Binary_Label columns."
        )

    metadata_required = [
        "Flow ID",
        "Source IP",
        "Destination IP",
        "Timestamp",
        "Source_File",
        "Attack_Category",
    ]

    missing = [
        col for col in metadata_required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Processed dataset is missing required columns: {missing}"
        )

    df["Label"] = df["Label"].astype(str).str.strip()
    df["Binary_Label"] = pd.to_numeric(
        df["Binary_Label"], errors="raise"
    ).astype(int)

    print(f"\nDataset shape: {df.shape}")

    print("\nOriginal attack distribution:")
    print(df["Label"].value_counts())

    # Exclude labels and metadata from model features.
    excluded = set(NON_FEATURES)

    feature_columns = [
        col for col in df.columns
        if col not in excluded
        and pd.api.types.is_numeric_dtype(df[col])
    ]

    if not feature_columns:
        raise ValueError("No numeric feature columns found.")

    print(f"\nNumber of features: {len(feature_columns)}")

    print("\nSplitting full dataset...")

    train_df, temp_df = train_test_split(
        df,
        test_size=0.40,
        stratify=df["Label"],
        random_state=RANDOM_STATE,
    )

    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df["Label"],
        random_state=RANDOM_STATE,
    )

    print(f"Training before sampling: {len(train_df):,}")
    print(f"Validation: {len(val_df):,}")
    print(f"Test: {len(test_df):,}")

    print("\nRare attack distribution in each split:")
    for name, split in [
        ("Train", train_df),
        ("Validation", val_df),
        ("Test", test_df),
    ]:
        print(f"\n{name}:")
        print(split["Label"].value_counts().tail(6))


    # DOWNSAMPLE ONLY BENIGN TRAINING ROWS

    benign_train = train_df[
        train_df["Binary_Label"] == 0
    ]

    attack_train = train_df[
        train_df["Binary_Label"] == 1
    ]

    if len(benign_train) > BENIGN_TRAIN_LIMIT:
        benign_train = benign_train.sample(
            n=BENIGN_TRAIN_LIMIT,
            random_state=RANDOM_STATE,
        )

    train_df = pd.concat(
        [benign_train, attack_train],
        ignore_index=True,
    ).sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

    print("\nTraining distribution after benign downsampling:")
    print(train_df["Label"].value_counts())


    X_train = prepare_features(train_df, feature_columns)
    X_val = prepare_features(val_df, feature_columns)
    X_test = prepare_features(test_df, feature_columns)

    y_train = train_df["Binary_Label"].to_numpy()
    y_val = val_df["Binary_Label"].to_numpy()
    y_test = test_df["Binary_Label"].to_numpy()

    results = []


    # RANDOM FOREST

    print("\n\nTraining Random Forest...")

    rf = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("model", RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )),
    ])

    rf.fit(X_train, y_train)

    val_prob = rf.predict_proba(X_val)[:, 1]
    print(
        "\nRandom Forest validation PR-AUC:",
        round(average_precision_score(y_val, val_prob), 4),
    )

    test_prob = rf.predict_proba(X_test)[:, 1]
    test_pred = (test_prob >= 0.5).astype(int)

    results.append(
        evaluate_model("Random Forest", y_test, test_pred, test_prob)
    )

    joblib.dump(rf, ARTIFACT_DIR / "random_forest.joblib")

    # XGBOOST

    print("\n\nTraining XGBoost...")

    try:
        from xgboost import XGBClassifier

        xgb = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("model", XGBClassifier(
                n_estimators=150,
                max_depth=6,
                learning_rate=0.1,
                subsample=0.8,
                colsample_bytree=0.8,
                scale_pos_weight=(
                    (y_train == 0).sum()
                    / max((y_train == 1).sum(), 1)
                ),
                eval_metric="logloss",
                tree_method="hist",
                random_state=RANDOM_STATE,
                n_jobs=-1,
            )),
        ])

        xgb.fit(X_train, y_train)

        val_prob = xgb.predict_proba(X_val)[:, 1]
        print(
            "\nXGBoost validation PR-AUC:",
            round(average_precision_score(y_val, val_prob), 4),
        )

        test_prob = xgb.predict_proba(X_test)[:, 1]
        test_pred = (test_prob >= 0.5).astype(int)

        results.append(
            evaluate_model("XGBoost", y_test, test_pred, test_prob)
        )

        joblib.dump(xgb, ARTIFACT_DIR / "xgboost.joblib")

    except ImportError:
        print("XGBoost unavailable. Install it using: pip install xgboost")


    # ISOLATION FOREST

    print("\n\nTraining Isolation Forest...")

    # Train using benign traffic only.
    benign_X = X_train[y_train == 0]

    iso = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )),
    ])

    iso.fit(benign_X)

    # Higher score means more anomalous.
    val_scores = -iso.decision_function(X_val)

    # Determine threshold using benign validation traffic only.
    benign_val_scores = val_scores[y_val == 0]

    iso_threshold = np.percentile(
        benign_val_scores, 95
    )

    test_scores = -iso.decision_function(X_test)

    iso_pred = (test_scores >= iso_threshold).astype(int)

    results.append(
        evaluate_model(
            "Isolation Forest",
            y_test,
            iso_pred,
            test_scores,
        )
    )

    joblib.dump(
        {
            "model": iso,
            "threshold": iso_threshold,
            "features": feature_columns,
        },
        ARTIFACT_DIR / "isolation_forest.joblib",
    )

    print(f"Isolation Forest threshold: {iso_threshold:.6f}")

    # AUTOENCODER

    print("\n\nTraining Autoencoder...")

    # Use benign training data only.
    ae_train = X_train[y_train == 0]

    if len(ae_train) > AUTOENCODER_TRAIN_LIMIT:
        ae_train = ae_train.sample(
            n=AUTOENCODER_TRAIN_LIMIT,
            random_state=RANDOM_STATE,
        )

    # Fit preprocessing using benign training data only.
    ae_imputer = SimpleImputer(strategy="median")
    ae_scaler = StandardScaler()

    ae_train_scaled = ae_scaler.fit_transform(
        ae_imputer.fit_transform(ae_train)
    )

    ae_val_scaled = ae_scaler.transform(
        ae_imputer.transform(X_val)
    )

    ae_test_scaled = ae_scaler.transform(
        ae_imputer.transform(X_test)
    )

    # Bottleneck architecture: 64 -> 16 -> 64.
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(64, 16, 64),
        activation="relu",
        solver="adam",
        learning_rate_init=0.001,
        max_iter=30,
        early_stopping=True,
        validation_fraction=0.1,
        random_state=RANDOM_STATE,
        batch_size=256,
    )

    autoencoder.fit(
        ae_train_scaled,
        ae_train_scaled,
    )

    # Reconstruction error measures unusual traffic.
    val_reconstructed = autoencoder.predict(ae_val_scaled)

    val_errors = np.mean(
        np.square(ae_val_scaled - val_reconstructed),
        axis=1,
    )

    benign_val_errors = val_errors[y_val == 0]

    ae_threshold = np.percentile(
        benign_val_errors,
        AUTOENCODER_THRESHOLD_PERCENTILE,
    )

    test_reconstructed = autoencoder.predict(ae_test_scaled)

    test_errors = np.mean(
        np.square(ae_test_scaled - test_reconstructed),
        axis=1,
    )

    ae_pred = (test_errors >= ae_threshold).astype(int)

    results.append(
        evaluate_model(
            "Autoencoder",
            y_test,
            ae_pred,
            test_errors,
        )
    )

    joblib.dump(
        {
            "model": autoencoder,
            "imputer": ae_imputer,
            "scaler": ae_scaler,
            "threshold": ae_threshold,
            "features": feature_columns,
        },
        ARTIFACT_DIR / "autoencoder.joblib",
    )

    # SAVE COMPARISON RESULTS

    results_df = pd.DataFrame(results)

    results_path = ARTIFACT_DIR / "model_comparison.csv"
    results_df.to_csv(results_path, index=False)

    print("\n\n========== FINAL MODEL COMPARISON ==========")
    print(results_df.to_string(index=False))

    print("\nAll available models saved in:", ARTIFACT_DIR)
    print("Comparison saved to:", results_path)


if __name__ == "__main__":
    main()
