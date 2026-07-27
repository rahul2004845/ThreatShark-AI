import json


def explain_prediction(model, features, top_n=8):
    importances = getattr(model, "feature_importances_", None)

    if importances is None:
        return []

    rows = []

    for name, importance in zip(model.feature_names_in_, importances):
        value = float(features.get(name, 0) or 0)
        rows.append(
            {
                "feature": name,
                "value": round(value, 4),
                "importance": round(float(importance), 6),
                "impact": round(abs(value) * float(importance), 4)
            }
        )

    return sorted(
        rows,
        key=lambda item: item["importance"],
        reverse=True
    )[:top_n]


def explain_to_text(explanation):
    return json.dumps(explanation)
