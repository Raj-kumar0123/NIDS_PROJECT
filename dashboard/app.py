import sys
import os
from datetime import datetime
import time

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import plotly.express as px
import plotly.graph_objects as go

pd.set_option("styler.render.max_elements", 20000000)

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.append(parent_dir)

from src.packet_capture import LivePacketSniffer

st.set_page_config(
    page_title="NetSentry | NIDS AI Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    .stApp { background-color: #0b1220; color: #e5e7eb; }
    [data-testid="stSidebar"] {
        background: #070d18;
        border-right: 1px solid #1e293b;
    }
    .brand {
        font-size: 1.4rem; font-weight: 800; color: #60a5fa;
        margin-bottom: 0.2rem;
    }
    .sub {
        color: #94a3b8; font-size: 0.85rem; margin-bottom: 1rem;
    }
    .kpi {
        background: #0f172a;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 16px;
        text-align: center;
    }
    .kpi h3 { margin: 0; font-size: 0.8rem; color: #94a3b8; }
    .kpi p { margin: 6px 0 0 0; font-size: 1.6rem; font-weight: 800; }
    .ok { color: #22c55e; }
    .bad { color: #ef4444; }
    .warn { color: #f59e0b; }
    .blue { color: #60a5fa; }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def load_assets():
    model = joblib.load("models/xgboost_model.pkl")
    iso_forest = joblib.load("models/isolation_forest.pkl")
    scaler = joblib.load("models/scaler.pkl")
    return model, iso_forest, scaler


try:
    model, iso_forest, scaler = load_assets()
    feature_names = list(scaler.feature_names_in_)
    sniffer = LivePacketSniffer()
except Exception as e:
    st.error(f"Model load failed: {e}")
    st.stop()


def map_attack_family(label):
    if label is None:
        return "Unknown"
    s = str(label).strip().lower()
    if s == "benign" or s == "normal":
        return "Normal"
    if "ddos" in s:
        return "DoS/DDoS"
    if "dos" in s or "hulk" in s or "goldeneye" in s or "slowloris" in s or "slowhttptest" in s or "heartbleed" in s:
        return "DoS/DDoS"
    if "portscan" in s or "port scan" in s:
        return "Port Scan"
    if "ftp-patator" in s or "ssh-patator" in s or "brute" in s:
        return "Brute Force"
    if "web" in s or "xss" in s or "sql" in s:
        return "Web Attack"
    if "bot" in s:
        return "Botnet"
    if "infiltration" in s:
        return "Infiltration"
    return "Attack"


def build_features(df_source):
    src = df_source.copy()
    src.columns = [str(c).strip() for c in src.columns]

    out = pd.DataFrame(0.0, index=np.arange(len(src)), columns=feature_names)

    drop_cols = [c for c in src.columns if c.lower() == "label"]
    src_x = src.drop(columns=drop_cols, errors="ignore")

    for col in feature_names:
        if col in src_x.columns:
            out[col] = pd.to_numeric(src_x[col], errors="coerce")

    out = out.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return out


def detect_dataframe(raw_df, progress=None):
    raw_df = raw_df.copy()
    raw_df.columns = [str(c).strip() for c in raw_df.columns]

    original_label = None
    for c in raw_df.columns:
        if c.lower() == "label":
            original_label = raw_df[c].astype(str)
            break

    X = build_features(raw_df)

    if progress:
        progress.progress(30, text="Scaling features...")

    X_scaled = scaler.transform(X)

    if progress:
        progress.progress(60, text="Running XGBoost + Isolation Forest...")

    preds = model.predict(X_scaled)
    proba = model.predict_proba(X_scaled)
    conf = np.max(proba, axis=1) * 100.0
    scores = iso_forest.decision_function(X_scaled)
    unknown = scores < 0

    if progress:
        progress.progress(85, text="Building result table...")

    result = pd.DataFrame()
    result["ID"] = np.arange(1, len(raw_df) + 1)

    port_col = None
    for col in ["Destination Port", "dst_port", "Dst Port", "Port"]:
        if col in raw_df.columns:
            port_col = col
            break
    if port_col:
        result["Dst Port"] = pd.to_numeric(raw_df[port_col], errors="coerce").fillna(0).astype(int).values
    else:
        result["Dst Port"] = 0

    proto_col = None
    for col in ["Protocol", "protocol", "Proto"]:
        if col in raw_df.columns:
            proto_col = col
            break
            
    def proto_map(v):
        try:
            v_int = int(float(v))
            return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(v_int, str(v_int))
        except Exception:
            s_val = str(v).strip()
            return s_val if s_val and s_val.lower() != "nan" else "TCP"

    if proto_col:
        result["Protocol"] = raw_df[proto_col].apply(proto_map).values
    else:
        result["Protocol"] = "TCP"

    dur_col = None
    for col in ["Flow Duration", "duration"]:
        if col in raw_df.columns:
            dur_col = col
            break
    if dur_col:
        result["Duration"] = pd.to_numeric(raw_df[dur_col], errors="coerce").fillna(0).round(3).values
    else:
        result["Duration"] = 0.0

    if "Total Fwd Packets" in raw_df.columns:
        result["Fwd Pkts"] = pd.to_numeric(raw_df["Total Fwd Packets"], errors="coerce").fillna(0).astype(int).values
    else:
        result["Fwd Pkts"] = 1

    if original_label is not None:
        family = original_label.apply(map_attack_family)
        display_type = [
            (family.iloc[i] if preds[i] == 1 and family.iloc[i] != "Normal" else ("Normal" if preds[i] == 0 else "Attack"))
            for i in range(len(preds))
        ]
        result["Detection"] = display_type
        result["Original_Label"] = original_label.values
    else:
        result["Detection"] = np.where(preds == 1, "Attack", "Normal")
        result["Original_Label"] = "N/A"

    result["Confidence"] = np.round(conf, 2)
    result["Unknown"] = np.where(unknown, "YES", "NO")
    result["Anomaly_Score"] = np.round(scores, 4)

    result = result[[
        "ID", "Duration", "Protocol", "Dst Port", "Fwd Pkts",
        "Detection", "Confidence", "Unknown", "Anomaly_Score", "Original_Label"
    ]]

    if progress:
        progress.progress(100, text="Done")

    return result, preds, unknown, conf


def style_table(df):
    def color_detection(val):
        v = str(val).strip()
        if v == "Normal":
            return 'background-color: #064e3b; color: #34d399; font-weight: bold; text-align: center;'
        else:
            return 'background-color: #7f1d1d; color: #fca5a5; font-weight: bold; text-align: center;'

    def color_unknown(val):
        v = str(val).strip()
        if v == "YES":
            return 'background-color: #78350f; color: #fde047; font-weight: bold; text-align: center;'
        else:
            return 'background-color: #064e3b; color: #34d399; font-weight: bold; text-align: center;'

    def color_confidence(val):
        return 'color: #38bdf8; font-weight: bold;'

    styler = df.style
    if "Detection" in df.columns:
        styler = styler.map(color_detection, subset=['Detection'])
    if "Unknown" in df.columns:
        styler = styler.map(color_unknown, subset=['Unknown'])
    if "Confidence" in df.columns:
        styler = styler.map(color_confidence, subset=['Confidence'])
        
    return styler


# ===================== SIDEBAR =====================
with st.sidebar:
    st.markdown('<div class="brand">NetSentry</div>', unsafe_allow_html=True)
    st.markdown('<div class="sub">NIDS • AI Security</div>', unsafe_allow_html=True)
    st.success("Demo Engine Online")
    st.caption("CSV & Continuous Live Sniffer")
    st.markdown("---")
    mode = st.radio(
        "Mode",
        ["CSV Attack Detection", "Live Monitor (Real-Time)", "Explainable AI"],
        index=0
    )
    st.markdown("---")
    st.caption("XGBoost + Isolation Forest + SHAP")


st.markdown("## 🛡️ Network Intrusion Detection System")
st.caption("Primary: CSV full-file detection • Real-Time: Live Packet Sniffer Engine")


# ===================== MODE 1: CSV (PRIMARY) =====================
if mode == "CSV Attack Detection":
    st.markdown("### 📁 Upload CSV & Detect Attacks")

    uploaded = st.file_uploader("Upload CICIDS CSV file", type=["csv"])

    if uploaded is not None:
        try:
            raw_df = pd.read_csv(uploaded)
            raw_df.columns = [str(c).strip() for c in raw_df.columns]

            st.success(f"File loaded successfully: **{raw_df.shape[0]} rows** × **{raw_df.shape[1]} columns**")

            colA, colB = st.columns([1, 3])
            with colA:
                run_btn = st.button("🔍 Run Full Detection", type="primary", use_container_width=True)

            if run_btn or 'csv_results' in st.session_state:
                if run_btn:
                    prog = st.progress(0, text="Starting full CSV detection...")
                    result_df, preds, unknown, conf = detect_dataframe(raw_df, progress=prog)
                    st.session_state['csv_results'] = (result_df, preds, unknown, conf)
                else:
                    result_df, preds, unknown, conf = st.session_state['csv_results']

                total = len(result_df)
                attack_n = int((result_df["Detection"] != "Normal").sum())
                normal_n = total - attack_n
                unknown_n = int((result_df["Unknown"] == "YES").sum())

                k1, k2, k3, k4 = st.columns(4)
                with k1:
                    st.markdown(f'<div class="kpi"><h3>Total Flows</h3><p class="blue">{total}</p></div>', unsafe_allow_html=True)
                with k2:
                    st.markdown(f'<div class="kpi"><h3>Normal</h3><p class="ok">{normal_n}</p></div>', unsafe_allow_html=True)
                with k3:
                    st.markdown(f'<div class="kpi"><h3>Attacks Detected</h3><p class="bad">{attack_n}</p></div>', unsafe_allow_html=True)
                with k4:
                    st.markdown(f'<div class="kpi"><h3>Unknown Flags</h3><p class="warn">{unknown_n}</p></div>', unsafe_allow_html=True)

                st.markdown("---")

                st.markdown("### 📊 Interactive Table Filters")
                filter_option = st.radio(
                    "Filter Rows to Display:",
                    ["🚨 Attacks Only", "⚠️ Unknown Threats Only", "🟢 Normal Traffic Only", "🔥 All Rows"],
                    horizontal=True
                )

                if filter_option == "🚨 Attacks Only":
                    display_df = result_df[result_df["Detection"] != "Normal"]
                elif filter_option == "⚠️ Unknown Threats Only":
                    display_df = result_df[result_df["Unknown"] == "YES"]
                elif filter_option == "🟢 Normal Traffic Only":
                    display_df = result_df[result_df["Detection"] == "Normal"]
                else:
                    display_df = result_df

                st.info(f"Displaying **{len(display_df)}** rows for selection: **{filter_option}**")

                if len(display_df) > 5000:
                    st.caption("⚠️ Displaying styled preview for top 5,000 rows. Download full CSV below.")
                    styled_df = style_table(display_df.head(5000))
                else:
                    styled_df = style_table(display_df)

                st.dataframe(styled_df, use_container_width=True, height=420)

                csv_out = display_df.to_csv(index=False).encode("utf-8")
                st.download_button(
                    "⬇️ Download Filtered Detection Results (CSV)",
                    data=csv_out,
                    file_name=f"netsentry_detection_{filter_option.replace(' ', '_')}_{datetime.now().strftime('%H%M%S')}.csv",
                    mime="text/csv"
                )

                st.markdown("### 📈 Detection Breakdown Chart")
                vc = result_df["Detection"].value_counts().reset_index()
                vc.columns = ["Detection", "Count"]
                fig = px.bar(
                    vc, x="Detection", y="Count", color="Detection",
                    color_discrete_map={
                        "Normal": "#22c55e",
                        "Attack": "#ef4444",
                        "DoS/DDoS": "#ef4444",
                        "Port Scan": "#f59e0b",
                        "Brute Force": "#f97316",
                        "Web Attack": "#a855f7",
                        "Botnet": "#e11d48"
                    }
                )
                fig.update_layout(
                    paper_bgcolor="#0f172a",
                    plot_bgcolor="#0f172a",
                    font_color="#e5e7eb",
                    height=320,
                    margin=dict(l=10, r=10, t=20, b=10)
                )
                st.plotly_chart(fig, use_container_width=True)

        except Exception as e:
            st.error(f"CSV processing failed: {e}")


# ===================== MODE 2: LIVE MONITOR (CONTINUOUS REFRESH LOOP) =====================
elif mode == "Live Monitor (Real-Time)":
    st.markdown("### 📡 Real-Time Continuous Live Sniffer")
    st.info("Continuous Sniffing Mode: Ye har cycle me live packets capture karega aur dashboard ko automatically update karta rahega.")

    c1, c2, c3, c4 = st.columns([1, 1, 1, 1])
    with c1:
        pkt_count = st.slider("Packets per cycle", 10, 200, 30)
    with c2:
        timeout_sec = st.slider("Sniff Timeout (sec)", 2, 10, 4)
    with c3:
        refresh_delay = st.slider("Loop Delay (sec)", 1, 10, 2)
    with c4:
        st.write("")
        st.write("")
        run_live = st.toggle("🔴 Start Continuous Live Sniffing", value=False)

    live_container = st.empty()

    if 'live_history' not in st.session_state:
        st.session_state['live_history'] = pd.DataFrame()

    if run_live:
        while run_live:
            with live_container.container():
                st.markdown(f"**⚡ Live Loop Running... Last Refresh: {datetime.now().strftime('%H:%M:%S')}**")
                
                live_df = sniffer.capture_packets(packet_count=pkt_count, timeout=timeout_sec)
                
                if live_df is not None and not live_df.empty:
                    # Feature prep
                    temp = pd.DataFrame(0.0, index=np.arange(len(live_df)), columns=feature_names)
                    if "Destination Port" in feature_names and "dst_port" in live_df.columns:
                        temp["Destination Port"] = live_df["dst_port"].values
                    if "Protocol" in feature_names and "protocol" in live_df.columns:
                        temp["Protocol"] = live_df["protocol"].values
                    if "Total Length of Fwd Packets" in feature_names and "length" in live_df.columns:
                        temp["Total Length of Fwd Packets"] = live_df["length"].values
                    
                    scaled = scaler.transform(temp)
                    preds = model.predict(scaled)
                    proba = model.predict_proba(scaled)
                    conf = np.max(proba, axis=1) * 100
                    scores = iso_forest.decision_function(scaled)

                    out = pd.DataFrame()
                    out["Time"] = datetime.now().strftime("%H:%M:%S")
                    out["Src IP"] = live_df.get("src_ip", "127.0.0.1")
                    out["Dst IP"] = live_df.get("dst_ip", "127.0.0.1")
                    out["Dst Port"] = live_df.get("dst_port", 0)
                    out["Length"] = live_df.get("length", 0)
                    out["Detection"] = np.where(preds == 1, "Attack", "Normal")
                    out["Confidence"] = np.round(conf, 2)
                    out["Unknown"] = np.where(scores < 0, "YES", "NO")
                    out["Anomaly_Score"] = np.round(scores, 4)

                    st.session_state['live_history'] = pd.concat([out, st.session_state['live_history']], ignore_index=True).head(500)

                hist_df = st.session_state['live_history']

                if not hist_df.empty:
                    total_p = len(hist_df)
                    attack_p = int((hist_df["Detection"] != "Normal").sum())
                    unknown_p = int((hist_df["Unknown"] == "YES").sum())
                    normal_p = total_p - attack_p

                    l1, l2, l3, l4 = st.columns(4)
                    l1.metric("Live Captured Flow", total_p)
                    l2.metric("Normal", normal_p)
                    l3.metric("Attacks Flagged", attack_p, delta_color="inverse")
                    l4.metric("Anomalies Flagged", unknown_p, delta_color="inverse")

                    if attack_p > 0 or unknown_p > 0:
                        st.error(f"🚨 LIVE SECURITY ALERT: {attack_p} Attacks & {unknown_p} Unknown Anomalies Detected in Stream!")

                    styled_live = style_table(hist_df)
                    st.dataframe(styled_live, use_container_width=True, height=400)
                else:
                    st.warning("Sniffing active... Generating network activity (e.g. run test attack script) to see packets.")

            time.sleep(refresh_delay)
    else:
        st.info("Toggle **'🔴 Start Continuous Live Sniffing'** to start automatic monitoring loop.")
        if not st.session_state['live_history'].empty:
            st.markdown("### 📜 Previous Live Session History")
            st.dataframe(style_table(st.session_state['live_history']), use_container_width=True, height=350)


# ===================== MODE 3: XAI =====================
else:
    st.markdown("### 🧠 Explainable AI (SHAP)")
    c1, c2 = st.columns(2)
    with c1:
        if os.path.exists("docs/shap_bar.png"):
            st.image("docs/shap_bar.png", caption="Top Features")
        else:
            st.warning("shap_bar.png missing")
    with c2:
        if os.path.exists("docs/shap_summary.png"):
            st.image("docs/shap_summary.png", caption="Feature Impact")
        else:
            st.warning("shap_summary.png missing")

st.markdown("---")
st.caption("NetSentry • Continuous Live & CSV Hybrid NIDS • XGBoost + Isolation Forest + SHAP")