import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta, timezone, timezone
from faker import Faker

fake = Faker()
rng  = np.random.default_rng(42)

ATTACK_TYPES = ["port_scan", "brute_force_ssh", "data_exfiltration", "geo_anomaly", "ddos"]

def _random_ip(internal: bool = True) -> str:
    if internal:
        return f"10.0.{random.randint(0,10)}.{random.randint(1,254)}"
    return fake.ipv4_public()

def _ts(base: datetime, offset_minutes: float = 0) -> str:
    return (base + timedelta(minutes=offset_minutes)).isoformat() + "Z"

def generate_normal(n: int = 500) -> pd.DataFrame:
    base = datetime.now(timezone.utc) - timedelta(hours=2)
    rows = []
    for i in range(n):
        rows.append({
            "event_time":    _ts(base, i * 0.24),
            "src_addr":      _random_ip(True),
            "dst_addr":      _random_ip(True),
            "src_port":      random.choice([22, 443, 80, 8080, 3306]),
            "dst_port":      random.choice([22, 443, 80, 8080, 3306]),
            "bytes":         int(rng.normal(50_000, 10_000)),
            "packets":       int(rng.normal(40, 10)),
            "action":        "ACCEPT",
            "protocol":      6,
            "event_name":    random.choice(["GetObject", "PutObject", "DescribeInstances", "ListBuckets"]),
            "source_ip":     _random_ip(True),
            "user_name":     random.choice(["alice", "bob", "charlie"]),
            "error_code":    "",
            "log_source":    "synthetic",
            "attack_type":   "none",
            "label":         0,
        })
    return pd.DataFrame(rows)

def generate_attack(attack_type: str, n: int = 30) -> pd.DataFrame:
    base = datetime.now(timezone.utc)
    rows = []

    if attack_type == "port_scan":
        for i in range(n):
            rows.append({
                "event_time": _ts(base, i * 0.05),
                "src_addr":   _random_ip(False),
                "dst_addr":   _random_ip(True),
                "src_port":   random.randint(1024, 65535),
                "dst_port":   i + 1,
                "bytes":      64,
                "packets":    1,
                "action":     "REJECT",
                "protocol":   6,
                "event_name": "NetworkConnection",
                "source_ip":  _random_ip(False),
                "user_name":  "unknown",
                "error_code": "AccessDenied",
                "log_source": "synthetic",
                "attack_type": "port_scan",
                "label":      1,
            })

    elif attack_type == "brute_force_ssh":
        target   = _random_ip(True)
        attacker = _random_ip(False)
        for i in range(n):
            rows.append({
                "event_time": _ts(base, i * 0.1),
                "src_addr":   attacker,
                "dst_addr":   target,
                "src_port":   random.randint(1024, 65535),
                "dst_port":   22,
                "bytes":      128,
                "packets":    2,
                "action":     "REJECT",
                "protocol":   6,
                "event_name": "ConsoleLogin",
                "source_ip":  attacker,
                "user_name":  "root",
                "error_code": "Failed authentication",
                "log_source": "synthetic",
                "attack_type": "brute_force_ssh",
                "label":      1,
            })

    elif attack_type == "data_exfiltration":
        for i in range(n):
            rows.append({
                "event_time": _ts(base, i * 2),
                "src_addr":   _random_ip(True),
                "dst_addr":   _random_ip(False),
                "src_port":   443,
                "dst_port":   443,
                "bytes":      int(rng.normal(500_000_000, 50_000_000)),
                "packets":    int(rng.normal(400_000, 40_000)),
                "action":     "ACCEPT",
                "protocol":   6,
                "event_name": "GetObject",
                "source_ip":  _random_ip(True),
                "user_name":  "alice",
                "error_code": "",
                "log_source": "synthetic",
                "attack_type": "data_exfiltration",
                "label":      1,
            })

    elif attack_type == "geo_anomaly":
        for i in range(n):
            rows.append({
                "event_time": _ts(base, i * 1),
                "src_addr":   fake.ipv4_public(),
                "dst_addr":   _random_ip(True),
                "src_port":   random.randint(1024, 65535),
                "dst_port":   443,
                "bytes":      int(rng.normal(5000, 1000)),
                "packets":    int(rng.normal(10, 3)),
                "action":     "ACCEPT",
                "protocol":   6,
                "event_name": "ConsoleLogin",
                "source_ip":  fake.ipv4_public(),
                "user_name":  "bob",
                "error_code": "",
                "log_source": "synthetic",
                "attack_type": "geo_anomaly",
                "label":      1,
            })

    elif attack_type == "ddos":
        target = _random_ip(True)
        for i in range(n):
            rows.append({
                "event_time": _ts(base, i * 0.01),
                "src_addr":   _random_ip(False),
                "dst_addr":   target,
                "src_port":   random.randint(1024, 65535),
                "dst_port":   80,
                "bytes":      random.randint(40, 200),
                "packets":    1,
                "action":     "ACCEPT",
                "protocol":   6,
                "event_name": "NetworkConnection",
                "source_ip":  _random_ip(False),
                "user_name":  "unknown",
                "error_code": "",
                "log_source": "synthetic",
                "attack_type": "ddos",
                "label":      1,
            })

    return pd.DataFrame(rows)

def generate_dataset(n_normal: int = 500, n_attack_each: int = 30) -> pd.DataFrame:
    frames = [generate_normal(n_normal)]
    for attack in ATTACK_TYPES:
        frames.append(generate_attack(attack, n_attack_each))
    df = pd.concat(frames, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
    return df