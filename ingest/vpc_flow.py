import boto3
import io
import pandas as pd
from config import AWS_REGION, VPC_FLOW_LOGS_BUCKET

VPC_FLOW_COLUMNS = [
    "version", "account_id", "interface_id", "src_addr", "dst_addr",
    "src_port", "dst_port", "protocol", "packets", "bytes",
    "start", "end", "action", "log_status"
]

def fetch_vpc_flow_logs(max_files: int = 20) -> pd.DataFrame:
    """Pull VPC Flow Logs from S3 and return as DataFrame."""
    s3 = boto3.client("s3", region_name=AWS_REGION)
    frames = []

    try:
        paginator = s3.get_paginator("list_objects_v2")
        pages = paginator.paginate(Bucket=VPC_FLOW_LOGS_BUCKET, PaginationConfig={"MaxItems": max_files})

        for page in pages:
            for obj in page.get("Contents", []):
                key = obj["Key"]
                body = s3.get_object(Bucket=VPC_FLOW_LOGS_BUCKET, Key=key)["Body"].read().decode("utf-8")
                lines = [l for l in body.strip().split("\n") if not l.startswith("version")]
                if not lines:
                    continue
                df = pd.read_csv(
                    io.StringIO("\n".join(lines)),
                    sep=" ", header=None,
                    names=VPC_FLOW_COLUMNS,
                    on_bad_lines="skip"
                )
                df["log_source"] = "vpc_flow"
                frames.append(df)
    except Exception as e:
        print(f"[VPC Flow] Error fetching logs: {e}")

    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
