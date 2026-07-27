import joblib
import pandas as pd

from config import MODEL_PATH

model = joblib.load(MODEL_PATH)

FEATURES = list(
    model.feature_names_in_
)

def predict_traffic(features):

    df = pd.DataFrame(
        [features]
    )

    df = df[FEATURES]

    prediction = model.predict(df)[0]

    confidence = max(
        model.predict_proba(df)[0]
    )

    return prediction, confidence
