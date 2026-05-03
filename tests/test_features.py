import pytest
import pandas as pd
from synthetic.generator import generate_dataset
from detection.features import engineer_features

def test_feature_shape():
    df = generate_dataset(n_normal=50, n_attack_each=5)
    X  = engineer_features(df)
    assert len(X) == len(df)
    assert X.shape[1] > 0

def test_no_nulls():
    df = generate_dataset(n_normal=50, n_attack_each=5)
    X  = engineer_features(df)
    assert not X.isnull().any().any(), "Feature matrix contains nulls"

def test_all_numeric():
    df = generate_dataset(n_normal=50, n_attack_each=5)
    X  = engineer_features(df)
    for col in X.columns:
        assert pd.api.types.is_numeric_dtype(X[col]), f"Column {col} is not numeric"
