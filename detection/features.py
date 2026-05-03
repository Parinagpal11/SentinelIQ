import pandas as pd
import numpy as np

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Turn raw log DataFrame into numeric feature matrix for Isolation Forest.
    Works on both real AWS logs and synthetic logs — uses only columns
    that exist in both.
    """
    out = pd.DataFrame()

    # ── Bytes ──
    if "bytes" in df.columns:
        out["bytes"] = pd.to_numeric(df["bytes"], errors="coerce").fillna(0)
    else:
        out["bytes"] = 0.0

    # ── Packets ──
    if "packets" in df.columns:
        out["packets"] = pd.to_numeric(df["packets"], errors="coerce").fillna(0)
    else:
        out["packets"] = 0.0

    # ── Bytes per packet ratio ──
    out["bytes_per_pkt"] = np.where(
        out["packets"] > 0, out["bytes"] / out["packets"], 0
    )

    # ── Destination port ──
    if "dst_port" in df.columns:
        out["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0)
    else:
        out["dst_port"] = 0.0

    # ── Source port ──
    if "src_port" in df.columns:
        out["src_port"] = pd.to_numeric(df["src_port"], errors="coerce").fillna(0)
    else:
        out["src_port"] = 0.0

    # ── Port scan signal: many distinct dst ports from same src ──
    if "src_addr" in df.columns and "dst_port" in df.columns:
        port_counts = df.groupby("src_addr")["dst_port"].nunique().reset_index()
        port_counts.columns = ["src_addr", "unique_dst_ports"]
        merged = df[["src_addr"]].merge(port_counts, on="src_addr", how="left")
        out["unique_dst_ports"] = merged["unique_dst_ports"].fillna(1).values
    else:
        out["unique_dst_ports"] = 1.0

    # ── Brute force signal: failed auth count from same src ──
    if "error_code" in df.columns and "src_addr" in df.columns:
        df["_is_fail"] = df["error_code"].astype(str).str.len() > 0
        fail_counts = df.groupby("src_addr")["_is_fail"].sum().reset_index()
        fail_counts.columns = ["src_addr", "fail_count"]
        merged = df[["src_addr"]].merge(fail_counts, on="src_addr", how="left")
        out["fail_count"] = merged["fail_count"].fillna(0).values
        df.drop(columns=["_is_fail"], inplace=True)
    else:
        out["fail_count"] = 0.0

    # ── Action: ACCEPT=0, REJECT=1 ──
    if "action" in df.columns:
        out["action_reject"] = (df["action"].astype(str).str.upper() == "REJECT").astype(float)
    else:
        out["action_reject"] = 0.0

    # ── Protocol ──
    if "protocol" in df.columns:
        out["protocol"] = pd.to_numeric(df["protocol"], errors="coerce").fillna(6)
    else:
        out["protocol"] = 6.0

    # ── Hour of day (behavioral baseline) ──
    if "event_time" in df.columns:
        try:
            ts = pd.to_datetime(df["event_time"], errors="coerce", utc=True)
            out["hour_of_day"] = ts.dt.hour.fillna(12).astype(float)
        except Exception:
            out["hour_of_day"] = 12.0
    else:
        out["hour_of_day"] = 12.0

    return out.astype(float)
