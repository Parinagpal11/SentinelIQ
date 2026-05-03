import os
import pandas as pd
from datetime import datetime
from config import FEEDBACK_PATH

def _ensure():
    os.makedirs(os.path.dirname(FEEDBACK_PATH), exist_ok=True)
    if not os.path.exists(FEEDBACK_PATH):
        pd.DataFrame(columns=[
            "timestamp", "event_index", "anomaly_score",
            "attack_type", "severity", "is_false_positive", "analyst_note"
        ]).to_csv(FEEDBACK_PATH, index=False)

def save_feedback(
    event_index:      int,
    anomaly_score:    float,
    attack_type:      str,
    severity:         str,
    is_false_positive: bool,
    analyst_note:     str = "",
) -> None:
    _ensure()
    row = pd.DataFrame([{
        "timestamp":          datetime.utcnow().isoformat(),
        "event_index":        event_index,
        "anomaly_score":      anomaly_score,
        "attack_type":        attack_type,
        "severity":           severity,
        "is_false_positive":  is_false_positive,
        "analyst_note":       analyst_note,
    }])
    row.to_csv(FEEDBACK_PATH, mode="a", header=False, index=False)

def load_feedback() -> pd.DataFrame:
    _ensure()
    return pd.read_csv(FEEDBACK_PATH)

def fp_count() -> int:
    try:
        df = load_feedback()
        return int(df["is_false_positive"].sum())
    except Exception:
        return 0
