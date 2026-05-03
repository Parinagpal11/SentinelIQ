import boto3
import json
import gzip
import io
import pandas as pd
from config import AWS_REGION, CLOUDTRAIL_BUCKET

def fetch_cloudtrail_logs(max_files: int = 20) -> pd.DataFrame:
    """Pull CloudTrail JSON logs from S3 and return as DataFrame."""
    s3 = boto3.client("s3", region_name=AWS_REGION)
    records = []

    try:
        paginator = s3.get_paginator("list_objects_v2")
        pages = paginator.paginate(Bucket=CLOUDTRAIL_BUCKET, PaginationConfig={"MaxItems": max_files})

        for page in pages:
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(".json.gz"):
                    continue
                body = s3.get_object(Bucket=CLOUDTRAIL_BUCKET, Key=key)["Body"].read()
                with gzip.open(io.BytesIO(body)) as f:
                    data = json.load(f)
                for event in data.get("Records", []):
                    records.append({
                        "event_time":       event.get("eventTime"),
                        "event_name":       event.get("eventName"),
                        "event_source":     event.get("eventSource"),
                        "source_ip":        event.get("sourceIPAddress"),
                        "user_agent":       event.get("userAgent"),
                        "user_name":        event.get("userIdentity", {}).get("userName", "unknown"),
                        "aws_region":       event.get("awsRegion"),
                        "error_code":       event.get("errorCode", ""),
                        "error_message":    event.get("errorMessage", ""),
                        "request_params":   str(event.get("requestParameters", "")),
                        "log_source":       "cloudtrail",
                    })
    except Exception as e:
        print(f"[CloudTrail] Error fetching logs: {e}")

    return pd.DataFrame(records)
