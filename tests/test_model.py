import pytest
import pandas as pd
from synthetic.generator import generate_dataset
from detection.features import engineer_features
from detection.model import train, predict

def test_train_and_predict():
    df    = generate_dataset(n_normal=100, n_attack_each=10)
    X     = engineer_features(df)
    model = train(X)
    preds = predict(model, X)
    assert "anomaly_score" in preds.columns
    assert "is_anomaly"    in preds.columns
    assert "severity"      in preds.columns
    assert "attack_type"   in preds.columns
    assert len(preds) == len(df)

def test_detects_attacks():
    from synthetic.generator import generate_normal, generate_attack
    normal  = generate_normal(200)
    attacks = pd.concat([
        generate_attack(a, 20)
        for a in ["port_scan", "brute_force_ssh", "data_exfiltration", "ddos"]
    ])
    df    = pd.concat([normal, attacks], ignore_index=True)
    X     = engineer_features(df)
    model = train(X)
    preds = predict(model, X)
    attack_preds = preds.iloc[len(normal):]
    normal_preds = preds.iloc[:len(normal)]
    avg_attack_score = attack_preds["anomaly_score"].mean()
    avg_normal_score = normal_preds["anomaly_score"].mean()
    assert avg_attack_score < avg_normal_score, (
        f"Attack scores ({avg_attack_score:.3f}) should be lower than "
        f"normal scores ({avg_normal_score:.3f})"
    )
