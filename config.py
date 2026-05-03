import os
from dotenv import load_dotenv

load_dotenv()

# AWS
AWS_REGION          = os.getenv("AWS_DEFAULT_REGION", "us-west-2")
AWS_ACCESS_KEY_ID   = os.getenv("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY")

# S3 sources
CLOUDTRAIL_BUCKET       = os.getenv("CLOUDTRAIL_BUCKET", "")
VPC_FLOW_LOGS_BUCKET    = os.getenv("VPC_FLOW_LOGS_BUCKET", "")
CLOUDWATCH_LOG_GROUP    = os.getenv("CLOUDWATCH_LOG_GROUP", "")

# Mode
LIVE_MODE = os.getenv("LIVE_MODE", "true").lower() == "true"

# Detection
ANOMALY_THRESHOLD    = float(os.getenv("ANOMALY_THRESHOLD", "-0.1"))
CONTAMINATION        = float(os.getenv("CONTAMINATION", "0.05"))
FP_RETRAIN_THRESHOLD = int(os.getenv("FP_RETRAIN_THRESHOLD", "10"))

# Paths
FEEDBACK_PATH = "feedback/feedback_store.csv"
MODEL_PATH    = "models/isolation_forest.pkl"
