import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from config import LIVE_MODE
from detection.features import engineer_features
from detection.model import train, load, predict, save
from detection.drift import update as drift_update, status as drift_status, reset as drift_reset
from feedback.store import save_feedback, load_feedback, fp_count

# ── page config ──
st.set_page_config(
    page_title="SentinelIQ",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
  [data-testid="stAppViewContainer"] { background: #0f1117; }
  .metric-card {
    background: #1a1f2e; border: 1px solid #2a3040;
    border-radius: 8px; padding: 16px; text-align: center;
  }
  .sev-HIGH   { color: #e74c3c; font-weight: 700; }
  .sev-MEDIUM { color: #f39c12; font-weight: 700; }
  .sev-LOW    { color: #27ae60; font-weight: 700; }
</style>
""", unsafe_allow_html=True)

# ── sidebar ──
st.sidebar.image("https://img.shields.io/badge/SentinelIQ-v1.0-blue", use_container_width=True)
st.sidebar.markdown("## ⚙️ Controls")
mode_label = "🟢 LIVE (AWS)" if LIVE_MODE else "🟡 SYNTHETIC"
st.sidebar.markdown(f"**Mode:** {mode_label}")

run_btn     = st.sidebar.button("▶ Run Detection", use_container_width=True)
retrain_btn = st.sidebar.button("🔄 Force Retrain", use_container_width=True)

st.sidebar.markdown("---")
st.sidebar.markdown("### Drift detector status")
ds = drift_status()
st.sidebar.metric("False positives logged", ds["fp_count"])
st.sidebar.metric("Retrain threshold",       ds["fp_threshold"])
if ds["drift_detected"]:
    st.sidebar.error("⚠️ Concept drift detected!")
else:
    st.sidebar.success("✅ Model stable")

# ── title ──
st.title("🛡️ SentinelIQ — Cloud Intrusion Detection")
st.caption(f"Iowa State University · CprE 5590 · {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")

# ── session state ──
if "results_df"  not in st.session_state: st.session_state.results_df  = None
if "raw_df"      not in st.session_state: st.session_state.raw_df      = None
if "model"       not in st.session_state: st.session_state.model       = None

# ── load data ──
def load_data():
    if LIVE_MODE:
        from ingest.cloudtrail  import fetch_cloudtrail_logs
        from ingest.vpc_flow    import fetch_vpc_flow_logs
        from ingest.cloudwatch  import fetch_cloudwatch_logs
        frames = []
        with st.spinner("Pulling CloudTrail logs..."):
            ct = fetch_cloudtrail_logs()
            if not ct.empty: frames.append(ct)
        with st.spinner("Pulling VPC Flow logs..."):
            vpc = fetch_vpc_flow_logs()
            if not vpc.empty: frames.append(vpc)
        with st.spinner("Pulling CloudWatch logs..."):
            cw = fetch_cloudwatch_logs()
            if not cw.empty: frames.append(cw)
        return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    else:
        from synthetic.generator import generate_dataset
        return generate_dataset(n_normal=500, n_attack_each=30)

# ── run detection ──
if run_btn:
    raw_df = load_data()
    if raw_df.empty:
        st.error("No logs fetched. Check your AWS credentials / bucket names in .env")
    else:
        X = engineer_features(raw_df)
        try:
            model = load()
        except FileNotFoundError:
            with st.spinner("No model found — training fresh model..."):
                model = train(X)
        st.session_state.model = model
        preds = predict(model, X)
        combined = pd.concat([raw_df.reset_index(drop=True), preds], axis=1)
        st.session_state.raw_df     = raw_df
        st.session_state.results_df = combined
        st.success(f"✅ Scanned {len(combined):,} events — {combined['is_anomaly'].sum()} anomalies detected")

# ── force retrain ──
if retrain_btn and st.session_state.raw_df is not None:
    X = engineer_features(st.session_state.raw_df)
    fb = load_feedback()
    with st.spinner("Retraining Isolation Forest..."):
        model = train(X)
    st.session_state.model = model
    drift_reset()
    st.success("✅ Model retrained and drift detector reset")

# ── display results ──
if st.session_state.results_df is not None:
    df = st.session_state.results_df

    anomalies = df[df["is_anomaly"]]
    total     = len(df)
    n_anom    = len(anomalies)
    n_high    = len(anomalies[anomalies["severity"] == "HIGH"])
    fp_total  = fp_count()

    # metrics row
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total events",   f"{total:,}")
    col2.metric("Anomalies",      f"{n_anom:,}")
    col3.metric("HIGH severity",  f"{n_high:,}")
    col4.metric("False positives logged", f"{fp_total:,}")

    st.markdown("---")
    tab1, tab2, tab3 = st.tabs(["🚨 Live Alerts", "📊 Score Trends", "📋 Feedback Log"])

    # ── tab 1: alerts ──
    with tab1:
        st.subheader("Detected anomalies")
        if anomalies.empty:
            st.info("No anomalies detected in this batch.")
        else:
            display_cols = ["anomaly_score", "severity", "attack_type", "log_source"]
            if "event_time" in anomalies.columns: display_cols = ["event_time"] + display_cols
            if "src_addr"   in anomalies.columns: display_cols.append("src_addr")
            if "dst_addr"   in anomalies.columns: display_cols.append("dst_addr")

            for idx, row in anomalies[display_cols].iterrows():
                with st.expander(
                    f"[{row.get('severity','?')}] {row.get('attack_type','unknown')} "
                    f"— score: {row['anomaly_score']:.4f}",
                    expanded=(row.get("severity") == "HIGH"),
                ):
                    st.json(row.to_dict())
                    c1, c2 = st.columns(2)
                    if c1.button("✅ Confirm (true positive)", key=f"tp_{idx}"):
                        save_feedback(idx, row["anomaly_score"], row.get("attack_type","?"),
                                      row.get("severity","?"), False)
                        drift_update(False)
                        st.success("Logged as true positive")
                    if c2.button("❌ False positive", key=f"fp_{idx}"):
                        save_feedback(idx, row["anomaly_score"], row.get("attack_type","?"),
                                      row.get("severity","?"), True)
                        should_retrain = drift_update(True)
                        if should_retrain:
                            st.warning("⚠️ Retraining triggered by drift / FP threshold!")
                            X = engineer_features(st.session_state.raw_df)
                            model = train(X)
                            st.session_state.model = model
                            drift_reset()
                        else:
                            st.info("Logged as false positive")

    # ── tab 2: score trends ──
    with tab2:
        st.subheader("Anomaly score distribution")
        fig1 = px.histogram(
            df, x="anomaly_score", color="is_anomaly",
            color_discrete_map={True: "#e74c3c", False: "#27ae60"},
            nbins=60, title="Score distribution (red = anomaly)",
            template="plotly_dark",
        )
        st.plotly_chart(fig1, use_container_width=True)

        if "attack_type" in df.columns:
            st.subheader("Attack type breakdown")
            type_counts = anomalies["attack_type"].value_counts().reset_index()
            type_counts.columns = ["attack_type", "count"]
            fig2 = px.bar(
                type_counts, x="attack_type", y="count",
                color="attack_type", template="plotly_dark",
                title="Anomalies by detected attack type",
            )
            st.plotly_chart(fig2, use_container_width=True)

    # ── tab 3: feedback ──
    with tab3:
        st.subheader("Analyst feedback log")
        fb_df = load_feedback()
        if fb_df.empty:
            st.info("No feedback logged yet.")
        else:
            st.dataframe(fb_df, use_container_width=True)
            fp_over_time = fb_df[fb_df["is_false_positive"] == True].copy()
            if not fp_over_time.empty:
                fp_over_time["timestamp"] = pd.to_datetime(fp_over_time["timestamp"])
                fig3 = px.line(
                    fp_over_time.sort_values("timestamp"),
                    x="timestamp", y=fp_over_time.index,
                    title="False positives over time",
                    template="plotly_dark",
                )
                st.plotly_chart(fig3, use_container_width=True)
else:
    st.info("👈 Click **Run Detection** in the sidebar to start.")
