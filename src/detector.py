import joblib
import numpy as np
import pandas as pd

from .config import ARTIFACT_DIR


class Detector:

    def __init__(self):
        self.rf = self._load("random_forest.joblib")
        self.xgb = self._load("xgboost.joblib")

        iso_artifact = self._load("isolation_forest.joblib")
        self.iso = None
        self.iso_threshold = None
        self.iso_features = []

        if isinstance(iso_artifact, dict):
            self.iso = iso_artifact.get("model")
            self.iso_threshold = iso_artifact.get("threshold")
            self.iso_features = iso_artifact.get("features", [])

        ae_artifact = self._load("autoencoder.joblib")

        self.autoencoder = None
        self.ae_imputer = None
        self.ae_scaler = None
        self.ae_threshold = None
        self.features = []

        if isinstance(ae_artifact, dict):
            self.autoencoder = ae_artifact.get("model")
            self.ae_imputer = ae_artifact.get("imputer")
            self.ae_scaler = ae_artifact.get("scaler")
            self.ae_threshold = ae_artifact.get("threshold")
            self.features = ae_artifact.get("features", [])

        if not self.features:
            raise RuntimeError(
                "Autoencoder feature metadata missing."
            )

        if self.iso is not None:
            if not self.iso_features:
                raise RuntimeError(
                    "Isolation Forest feature metadata missing. "
                    "Check isolation_forest.joblib."
                )

            if list(self.iso_features) != list(self.features):
                raise RuntimeError(
                    "Isolation Forest and Autoencoder feature lists differ."
                )

        if self.rf is not None:
            self._validate_model_features(self.rf, "Random Forest")

        if self.xgb is not None:
            self._validate_model_features(self.xgb, "XGBoost")

        self.available_models = {
            "random_forest": self.rf is not None,
            "xgboost": self.xgb is not None,
            "isolation_forest": self.iso is not None,
            "autoencoder": self.autoencoder is not None,
        }

        print("Loaded Sentinel detectors:")
        print(f"Feature count: {len(self.features)}")

        for name, available in self.available_models.items():
            print(f"{name}: {'Available' if available else 'Unavailable'}")

    @staticmethod
    def _load(filename):
        path = ARTIFACT_DIR / filename

        if not path.exists():
            return None

        return joblib.load(path)

    def _validate_model_features(self, model, model_name):
        model_features = getattr(model, "feature_names_in_", None)

        if model_features is not None:
            if list(model_features) != list(self.features):
                raise RuntimeError(
                    f"{model_name} feature order does not match "
                    "the Autoencoder feature list."
                )

    def _prepare(self, event):

        if not isinstance(event, dict):
            raise TypeError(
                "Detector input must be a feature dictionary."
            )

        missing = [
            feature
            for feature in self.features
            if feature not in event
        ]

        if missing:
            raise ValueError(
                f"{len(missing)} required CIC-IDS2017 features missing. "
                f"Examples: {missing[:5]}"
            )

        row = pd.DataFrame([event])
        row = row.reindex(columns=self.features)
        row = row.apply(pd.to_numeric, errors="coerce")
        row = row.replace([np.inf, -np.inf], np.nan)

        return row

    def predict(self, event: dict) -> dict:

        row = self._prepare(event)

        result = {
            "models_available": self.available_models,
            "features_used": len(self.features),
        }

        # Random Forest
        if self.rf is not None:
            probability = float(
                self.rf.predict_proba(row)[0, 1]
            )

            result["random_forest"] = {
                "attack_probability": probability,
                "prediction": int(probability >= 0.5),
            }

        # XGBoost
        if self.xgb is not None:
            probability = float(
                self.xgb.predict_proba(row)[0, 1]
            )

            result["xgboost"] = {
                "attack_probability": probability,
                "prediction": int(probability >= 0.5),
            }

        # Isolation Forest
        if self.iso is not None:
            score = float(
                -self.iso.decision_function(row)[0]
            )

            result["isolation_forest"] = {
                "anomaly_score": score,
                "threshold": float(self.iso_threshold),
                "is_anomaly": bool(
                    score >= self.iso_threshold
                ),
            }

        # Autoencoder
        if self.autoencoder is not None:
            transformed = self.ae_imputer.transform(row)
            transformed = self.ae_scaler.transform(transformed)

            reconstructed = self.autoencoder.predict(transformed)

            error = float(
                np.mean(
                    np.square(transformed - reconstructed)
                )
            )

            result["autoencoder"] = {
                "reconstruction_error": error,
                "threshold": float(self.ae_threshold),
                "is_anomaly": bool(
                    error >= self.ae_threshold
                ),
            }

        return result
