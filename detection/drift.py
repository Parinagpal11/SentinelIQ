from river.drift import ADWIN
import pandas as pd
from config import FP_RETRAIN_THRESHOLD

_adwin = ADWIN()
_fp_count = 0

def update(is_false_positive: bool) -> bool:
    """
    Feed one feedback signal into the drift detector.
    Returns True if retraining should be triggered.
    """
    global _fp_count, _adwin
    value = 1.0 if is_false_positive else 0.0
    _adwin.update(value)

    if is_false_positive:
        _fp_count += 1

    drift_detected = _adwin.drift_detected
    fp_threshold_hit = _fp_count >= FP_RETRAIN_THRESHOLD

    if drift_detected or fp_threshold_hit:
        _fp_count = 0
        return True

    return False

def reset() -> None:
    global _adwin, _fp_count
    _adwin = ADWIN()
    _fp_count = 0

def status() -> dict:
    return {
        "drift_detected": _adwin.drift_detected,
        "fp_count":       _fp_count,
        "fp_threshold":   FP_RETRAIN_THRESHOLD,
    }
