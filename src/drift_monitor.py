import json
import os

from alert_store import list_feature_samples
from config import MODEL_DIR


BASELINE_PATH = os.path.join(MODEL_DIR, "feature_baseline.json")


def load_baseline():
    if not os.path.exists(BASELINE_PATH):
        return None

    with open(BASELINE_PATH, "r") as f:
        return json.load(f)


def get_drift_summary():
    baseline = load_baseline()
    samples = list_feature_samples(limit=500)

    if not baseline:
        return {
            "status": "missing-baseline",
            "message": "Retrain model to generate feature_baseline.json",
            "features": []
        }

    if not samples:
        return {
            "status": "no-live-samples",
            "message": "No live ML samples captured yet",
            "features": []
        }

    parsed = [
        json.loads(row["features_json"])
        for row in samples
    ]

    rows = []
    for feature, stats in baseline.items():
        live_values = [
            float(item.get(feature, 0) or 0)
            for item in parsed
        ]
        live_mean = sum(live_values) / max(len(live_values), 1)
        train_mean = float(stats.get("mean", 0) or 0)
        train_std = max(float(stats.get("std", 0) or 0), 1.0)
        z_score = abs(live_mean - train_mean) / train_std
        rows.append(
            {
                "feature": feature,
                "training_mean": round(train_mean, 4),
                "live_mean": round(live_mean, 4),
                "drift_score": round(z_score, 4),
                "status": "DRIFT" if z_score >= 3 else "OK"
            }
        )

    return {
        "status": "ok",
        "sample_count": len(samples),
        "features": sorted(
            rows,
            key=lambda row: row["drift_score"],
            reverse=True
        )[:15]
    }
