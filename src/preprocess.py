import os
import pandas as pd
from scipy.io import arff
from sklearn.preprocessing import LabelEncoder


# Load ARFF file and decode byte strings
def load_and_preprocess_arff(filepath):
    print(f"Loading dataset from: {filepath}")

    data, meta = arff.loadarff(filepath)

    df = pd.DataFrame(data)

    # Decode byte strings to normal strings
    for col in df.columns:
        if df[col].dtype == object:
            df[col] = df[col].apply(
                lambda x: x.decode("utf-8") if isinstance(x, bytes) else x
            )

    print(f"Dataset loaded successfully!")
    print(f"Shape: {df.shape}")

    return df


# Encode categorical columns
def encode_features(df):
    label_encoders = {}

    for col in df.columns:
        if df[col].dtype == object:
            le = LabelEncoder()
            df[col] = le.fit_transform(df[col].astype(str))
            label_encoders[col] = le

    print("Categorical features encoded successfully!")

    return df, label_encoders


# Save processed dataset
def save_to_csv(df, output_path):
    df.to_csv(output_path, index=False)
    print(f"Saved preprocessed data to: {output_path}")


if __name__ == "__main__":

    # Get project root directory
    BASE_DIR = os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )

    # Dataset path
    input_path = os.path.join(
        BASE_DIR,
        "data",
        "KDDTrain+.arff"
    )

    # Output path
    output_path = os.path.join(
        BASE_DIR,
        "data",
        "KDDTrain+Multi.csv"
    )

    print("\n=== Cybersecurity Threat AI Preprocessing ===\n")

    # Check file existence
    if not os.path.exists(input_path):
        print(f"ERROR: Dataset not found!")
        print(f"Expected location: {input_path}")
        exit()

    df = load_and_preprocess_arff(input_path)

    df, encoders = encode_features(df)

    save_to_csv(df, output_path)

    print("\nPreprocessing completed successfully!")