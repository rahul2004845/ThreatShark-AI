import os
import pandas as pd
import joblib

# Project root directory
BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

# Paths
MODEL_PATH = os.path.join(
    BASE_DIR,
    "models",
    "threat_detector_rf.pkl"
)

DATA_PATH = os.path.join(
    BASE_DIR,
    "data",
    "KDDTrain+Multi.csv"
)

print("Loading model...")
model = joblib.load(MODEL_PATH)

print("Loading dataset...")
df = pd.read_csv(DATA_PATH)

print(f"Dataset Shape: {df.shape}")

# Correct target column
TARGET_COLUMN = "class"

if TARGET_COLUMN not in df.columns:
    raise Exception(
        f"Target column '{TARGET_COLUMN}' not found.\n"
        f"Available columns:\n{df.columns.tolist()}"
    )

# Features only
X = df.drop(columns=[TARGET_COLUMN])

print("Making predictions...")

# Predictions
predictions = model.predict(X)

# Confidence scores
confidences = model.predict_proba(X).max(axis=1)

print("\n=== Sample Predictions ===\n")

for i in range(min(10, len(predictions))):
    print(
        f"Record {i+1}: "
        f"Prediction = {predictions[i]}, "
        f"Confidence = {confidences[i]:.4f}"
    )

print("\nPrediction completed successfully!")

# Summary
unique_preds = pd.Series(predictions).value_counts()

print("\n=== Prediction Summary ===")
print(unique_preds)