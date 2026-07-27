import os

import joblib
import numpy as np
import pandas as pd
from config import DATA_DIR, MODEL_DIR, MODEL_PATH, ROWS_PER_FILE
from feature_extractor import FEATURE_COLUMNS
from mitre_mapper import normalize_threat
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
import json

DATASET_PATTERN = ".pcap_ISCX.csv"
TARGET_COLUMN = "label"
METRICS_PATH = os.path.join(MODEL_DIR, "model_metrics.json")
BASELINE_PATH = os.path.join(MODEL_DIR, "feature_baseline.json")

def find_cic_csv_files():
    files = []

    for filename in os.listdir(DATA_DIR):
        if filename.endswith(DATASET_PATTERN):
            files.append(os.path.join(DATA_DIR, filename))

    if not files:
        raise FileNotFoundError(
            f"No CIC-IDS-2017 CSV files ending with '{DATASET_PATTERN}' "
            f"were found in {DATA_DIR}"
        )

    return sorted(files)


def load_cic_dataset(csv_files):
    frames = []

    for path in csv_files:
        print(f"Loading: {os.path.basename(path)}", flush=True)
        df = pd.read_csv(
            path,
            low_memory=False,
            nrows=ROWS_PER_FILE if ROWS_PER_FILE > 0 else None,
        )
        df.columns = df.columns.str.strip().str.lower()
        frames.append(df)

    combined = pd.concat(frames, ignore_index=True)
    print(f"\nCombined dataset shape: {combined.shape}", flush=True)

    return combined


def build_live_feature_dataset(df):
    required_columns = [
        "destination port",
        "flow duration",
        "total fwd packets",
        "total backward packets",
        "total length of fwd packets",
        "total length of bwd packets",
        "fwd packet length max",
        "fwd packet length min",
        "fwd packet length mean",
        "fwd packet length std",
        "bwd packet length max",
        "bwd packet length min",
        "bwd packet length mean",
        "bwd packet length std",
        "flow packets/s",
        "flow bytes/s",
        "min packet length",
        "max packet length",
        "packet length mean",
        "packet length std",
        "packet length variance",
        "fin flag count",
        "syn flag count",
        "rst flag count",
        "psh flag count",
        "ack flag count",
        "urg flag count",
        "down/up ratio",
        "average packet size",
        TARGET_COLUMN,
    ]

    missing_columns = [
        col for col in required_columns if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            "Missing required CIC columns:\n"
            f"{missing_columns}\n\n"
            "Check that you extracted MachineLearningCSV.zip."
        )

    features = pd.DataFrame()

    features["destination_port"] = df["destination port"]
    features["duration"] = df["flow duration"] / 1_000_000
    features["total_fwd_packets"] = df["total fwd packets"]
    features["total_backward_packets"] = df["total backward packets"]
    features["total_length_of_fwd_packets"] = df["total length of fwd packets"]
    features["total_length_of_bwd_packets"] = df["total length of bwd packets"]
    features["fwd_packet_length_max"] = df["fwd packet length max"]
    features["fwd_packet_length_min"] = df["fwd packet length min"]
    features["fwd_packet_length_mean"] = df["fwd packet length mean"]
    features["fwd_packet_length_std"] = df["fwd packet length std"]
    features["bwd_packet_length_max"] = df["bwd packet length max"]
    features["bwd_packet_length_min"] = df["bwd packet length min"]
    features["bwd_packet_length_mean"] = df["bwd packet length mean"]
    features["bwd_packet_length_std"] = df["bwd packet length std"]
    features["flow_bytes_per_second"] = df["flow bytes/s"]
    features["flow_packets_per_second"] = df["flow packets/s"]
    features["min_packet_length"] = df["min packet length"]
    features["max_packet_length"] = df["max packet length"]
    features["packet_length_mean"] = df["packet length mean"]
    features["packet_length_std"] = df["packet length std"]
    features["packet_length_variance"] = df["packet length variance"]
    features["fin_flag_count"] = df["fin flag count"]
    features["syn_flag_count"] = df["syn flag count"]
    features["rst_flag_count"] = df["rst flag count"]
    features["psh_flag_count"] = df["psh flag count"]
    features["ack_flag_count"] = df["ack flag count"]
    features["urg_flag_count"] = df["urg flag count"]
    features["down_up_ratio"] = df["down/up ratio"]
    features["average_packet_size"] = df["average packet size"]

    labels = df[TARGET_COLUMN].astype(str).str.strip()
    features[TARGET_COLUMN] = labels.apply(normalize_threat)

    features = features.replace([np.inf, -np.inf], np.nan)
    features = features.dropna()

    for column in FEATURE_COLUMNS:
        features[column] = pd.to_numeric(features[column], errors="coerce")

    features = features.dropna()

    return features


def build_candidate_models():
    return {
        "RandomForest": RandomForestClassifier(
            n_estimators=200,
            max_depth=24,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),
        "ExtraTrees": ExtraTreesClassifier(
            n_estimators=300,
            max_depth=28,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),
    }


def evaluate_model(model, X_test, y_test, labels):
    predictions = model.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)
    report = classification_report(
        y_test,
        predictions,
        labels=labels,
        output_dict=True,
        zero_division=0
    )
    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=labels
    )

    return {
        "accuracy": accuracy,
        "macro_f1": report["macro avg"]["f1-score"],
        "weighted_f1": report["weighted avg"]["f1-score"],
        "classification_report": report,
        "confusion_matrix": matrix.tolist(),
        "text_report": classification_report(
            y_test,
            predictions,
            labels=labels,
            zero_division=0
        )
    }


def train_model(df):
    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    print("\nClasses found:")
    print(y.value_counts())

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    labels = sorted(y.unique())
    candidates = build_candidate_models()
    trained_models = {}
    model_results = {}

    for model_name, model in candidates.items():
        print(f"\nTraining {model_name}...")
        model.fit(X_train, y_train)
        result = evaluate_model(model, X_test, y_test, labels)
        trained_models[model_name] = model
        model_results[model_name] = result

        print(
            f"{model_name} completed: "
            f"accuracy={result['accuracy']:.4f}, "
            f"macro_f1={result['macro_f1']:.4f}, "
            f"weighted_f1={result['weighted_f1']:.4f}"
        )

    best_model_name = max(
        model_results,
        key=lambda name: (
            model_results[name]["macro_f1"],
            model_results[name]["accuracy"]
        )
    )
    best_model = trained_models[best_model_name]
    best_result = model_results[best_model_name]

    print(f"\nBest model selected: {best_model_name}")
    print(f"Accuracy: {best_result['accuracy']:.4f}")
    print(f"Macro F1: {best_result['macro_f1']:.4f}")
    print("\nClassification Report:")
    print(best_result["text_report"])

    metrics = {
        "selected_model": best_model_name,
        "accuracy": best_result["accuracy"],
        "macro_f1": best_result["macro_f1"],
        "weighted_f1": best_result["weighted_f1"],
        "labels": labels,
        "classification_report": best_result["classification_report"],
        "confusion_matrix": best_result["confusion_matrix"],
        "model_comparison": {
            name: {
                "accuracy": result["accuracy"],
                "macro_f1": result["macro_f1"],
                "weighted_f1": result["weighted_f1"],
                "classification_report": result["classification_report"],
                "confusion_matrix": result["confusion_matrix"],
            }
            for name, result in model_results.items()
        },
        "feature_columns": FEATURE_COLUMNS,
        "rows_used": len(df)
    }

    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=4)

    print(f"\nMetrics saved: {METRICS_PATH}")

    baseline = {}
    for column in FEATURE_COLUMNS:
        baseline[column] = {
            "mean": float(X[column].mean()),
            "std": float(X[column].std() or 0),
            "min": float(X[column].min()),
            "max": float(X[column].max())
        }

    with open(BASELINE_PATH, "w") as f:
        json.dump(baseline, f, indent=4)

    print(f"Feature baseline saved: {BASELINE_PATH}")

    return best_model


if __name__ == "__main__":
    os.makedirs(MODEL_DIR, exist_ok=True)

    print("\n=== CIC-IDS-2017 Training ===\n")
    if ROWS_PER_FILE > 0:
        print(
            f"Using up to {ROWS_PER_FILE:,} rows per CSV. "
            "Set ROWS_PER_FILE=0 to train on the full dataset.\n",
            flush=True,
        )
    else:
        print("Using the full dataset.\n", flush=True)

    csv_files = find_cic_csv_files()
    raw_df = load_cic_dataset(csv_files)
    training_df = build_live_feature_dataset(raw_df)

    print(f"\nTraining dataset shape: {training_df.shape}")
    print(f"Features used: {FEATURE_COLUMNS}")

    rf_model = train_model(training_df)

    joblib.dump(rf_model, MODEL_PATH)

    print("\nModel saved successfully!")
    print(f"Location: {MODEL_PATH}")
