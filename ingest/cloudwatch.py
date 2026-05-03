import boto3
import pandas as pd
import time
from config import AWS_REGION, CLOUDWATCH_LOG_GROUP

def fetch_cloudwatch_logs(hours_back: int = 1) -> pd.DataFrame:
    """Pull recent CloudWatch log events and return as DataFrame."""
    client = boto3.client("logs", region_name=AWS_REGION)
    records = []
    end_time   = int(time.time() * 1000)
    start_time = end_time - (hours_back * 3600 * 1000)

    try:
        paginator = client.get_paginator("filter_log_events")
        pages = paginator.paginate(
            logGroupName=CLOUDWATCH_LOG_GROUP,
            startTime=start_time,
            endTime=end_time,
        )
        for page in pages:
            for event in page.get("events", []):
                records.append({
                    "timestamp":    event.get("timestamp"),
                    "log_stream":   event.get("logStreamName"),
                    "message":      event.get("message"),
                    "log_source":   "cloudwatch",
                })
    except Exception as e:
        print(f"[CloudWatch] Error fetching logs: {e}")

    return pd.DataFrame(records)
