import pytest
from detection.drift import update, reset, status

def test_no_retrain_on_few_fp():
    reset()
    for _ in range(3):
        result = update(True)
    assert result == False

def test_retrain_on_fp_threshold():
    reset()
    result = False
    for _ in range(10):
        result = update(True)
    assert result == True

def test_no_retrain_on_true_positives():
    reset()
    for _ in range(20):
        result = update(False)
    assert result == False
