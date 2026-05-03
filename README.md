# SentinelIQ — AI-Powered Cloud Intrusion Detection System

> CprE 5590 · Iowa State University · us-west-2

SentinelIQ is an adaptive, open-source intrusion detection system for AWS environments.
It uses **Isolation Forest** (Liu et al., 2008) for unsupervised anomaly detection across
CloudTrail, VPC Flow Logs, and CloudWatch, combined with **ADWIN** concept drift detection
(Bifet & Gavalda, 2007) to automatically retrain the model when the environment changes.

## Architecture

```
AWS Log Sources (CloudTrail · VPC Flow Logs · CloudWatch)
        ↓
S3 Bucket → boto3 Puller → Log Parser
        ↓
Feature Extractor → Isolation Forest → Alert Classifier → Drift Detector (ADWIN)
        ↓
Analyst Feedback Loop (confirm / false positive → retrain)
        ↓
Streamlit Dashboard (live alerts · anomaly scores · model health)
```

## Attack types detected

| Attack            | Signal used                                      |
|-------------------|--------------------------------------------------|
| Port scan         | Many unique destination ports from one source IP |
| Brute force SSH   | Repeated failed auth on port 22                  |
| Data exfiltration | Abnormally high bytes transferred outbound       |
| Geo anomaly       | Login from unusual IP / hour                     |
| DDoS              | Spike in packet count to single destination      |

## Quickstart

### 1. Clone and set up

```bash
git clone https://github.com/YOUR_USERNAME/sentineliq.git
cd sentineliq
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and fill in your AWS bucket names and credentials
```

### 3. Run in synthetic mode (no AWS needed)

```bash
# In .env set: LIVE_MODE=false
streamlit run dashboard/app.py
```

### 4. Run with live AWS logs

```bash
# In .env set: LIVE_MODE=true and fill bucket names
streamlit run dashboard/app.py
```

### 5. Run tests

```bash
pytest tests/ -v
```

## Project structure

```
sentineliq/
├── config.py               # All config from .env
├── ingest/
│   ├── cloudtrail.py       # Pull CloudTrail logs from S3
│   ├── vpc_flow.py         # Pull VPC Flow Logs from S3
│   └── cloudwatch.py       # Pull CloudWatch log events
├── synthetic/
│   └── generator.py        # Synthetic AWS log generator (demo/fallback)
├── detection/
│   ├── features.py         # Feature engineering (5 attack signatures)
│   ├── model.py            # Isolation Forest wrapper (train/predict/save/load)
│   └── drift.py            # ADWIN concept drift detector
├── feedback/
│   └── store.py            # Analyst feedback store (CSV)
├── dashboard/
│   └── app.py              # Streamlit dashboard
├── models/                 # Saved model artifacts (auto-created)
├── tests/
│   ├── test_features.py
│   ├── test_model.py
│   └── test_drift.py
├── .env.example
├── requirements.txt
└── README.md
```

## References

- Liu, F. T., Ting, K. M., & Zhou, Z. H. (2008). Isolation forest. *ICDM*.
- Bifet, A., & Gavalda, R. (2007). Learning from time-changing data with adaptive windowing. *SIAM SDM*.
- Kumar, R. S. S., et al. (2017). Practical machine learning for cloud intrusion detection. *ACM AISec*.
