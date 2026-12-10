from pathlib import Path
import joblib, numpy as np, pandas as pd
from backend.core.config import MODEL_DIR
from backend.ml.live_features import LIVE_FEATURES

class LiveInference:
    def __init__(self):
        self.prep=joblib.load(MODEL_DIR/"live_preprocessor.joblib")
        self.models={
            "xgboost":joblib.load(MODEL_DIR/"live_xgboost.joblib"),
            "random_forest":joblib.load(MODEL_DIR/"live_random_forest.joblib"),
            "isolation_forest":joblib.load(MODEL_DIR/"live_isolation_forest.joblib")
        }
    def predict(self, features=None, model_name="xgboost"):
        if not features:
            features = {}
        row = {}
        for k in LIVE_FEATURES:
            val = features.get(k)
            if val is None:
                val = "-" if k in ("proto", "service", "state") else 0
            row[k] = val
        x = pd.DataFrame([row])
        z = self.prep.transform(x)
        if model_name not in self.models:
            model_name = "xgboost"
        model = self.models[model_name]
        if model_name == "isolation_forest":
            raw = int(model.predict(z)[0])
            pred = 1 if raw == -1 else 0
            score = float(-model.decision_function(z)[0])
            confidence = min(1.0, max(0.0, 0.5 + score))
        else:
            pred = int(model.predict(z)[0])
            p = float(model.predict_proba(z)[0, 1])
            confidence = p if pred == 1 else 1.0 - p
            score = p

        if pred == 1:
            risk = "MEDIUM" if score < 0.6 else "HIGH" if score < 0.85 else "CRITICAL"
        else:
            risk = "LOW" if confidence >= 0.6 else "MEDIUM"

        return {
            "prediction": "MALICIOUS" if pred else "NORMAL",
            "confidence": round(confidence, 4),
            "anomaly_score": round(score, 4),
            "risk_level": risk,
            "model_name": model_name
        }

