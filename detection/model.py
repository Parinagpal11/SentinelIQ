import os
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from config import CONTAMINATION, ANOMALY_THRESHOLD, MODEL_PATH

def train(X: pd.DataFrame) -> IsolationForest:
    """Train Isolation Forest on feature matrix X."""
    model = IsolationForest(
        n_estimators=100,
        contamination=CONTAMINATION,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X)
    save(model)
    return model

def save(model: IsolationForest) -> None:
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)

def load() -> IsolationForest:
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)

def predict(model: IsolationForest, X: pd.DataFrame) -> pd.DataFrame:
    """
    Run anomaly detection. Returns DataFrame with:
      - anomaly_score  : raw decision function score (lower = more anomalous)
      - is_anomaly     : True if score < ANOMALY_THRESHOLD
      - severity       : HIGH / MEDIUM / LOW
      - attack_type    : heuristic classification of attack category
    """
    scores = model.decision_function(X)
    results = pd.DataFrame({"anomaly_score": scores})
    results["is_anomaly"] = scores < ANOMALY_THRESHOLD

    def severity(s):
        if s < -0.3:  return "HIGH"
        if s < -0.15: return "MEDIUM"
        return "LOW"

    results["severity"] = results["anomaly_score"].apply(severity)

    # heuristic attack type from features
    results["attack_type"] = "unknown"
    if "unique_dst_ports" in X.columns:
        results.loc[X["unique_dst_ports"] > 20, "attack_type"] = "port_scan"
    if "fail_count" in X.columns:
        results.loc[X["fail_count"] > 5, "attack_type"] = "brute_force_ssh"
    if "bytes" in X.columns:
        results.loc[X["bytes"] > 200_000_000, "attack_type"] = "data_exfiltration"
    if "hour_of_day" in X.columns:
        results.loc[
            (X["hour_of_day"] < 5) | (X["hour_of_day"] > 22), "attack_type"
        ] = "geo_anomaly"
    if "packets" in X.columns:
        results.loc[X["packets"] > 100_000, "attack_type"] = "ddos"

    return results
