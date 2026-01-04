import streamlit as st
import pandas as pd
from datetime import timedelta
import matplotlib.pyplot as plt

# -----------------------------
# Page Config
# -----------------------------
st.set_page_config(
    page_title="Cybersecurity SOC Dashboard",
    layout="wide"
)

st.title("🛡️ Cybersecurity Log Analysis Dashboard")
st.markdown("Real-time authentication & security event monitoring")

LOG_FILE = "data/auth_logs.csv"

# -----------------------------
# Load Data
# -----------------------------
@st.cache_data
def load_logs():
    df = pd.read_csv(LOG_FILE)

    # Remove accidental headers
    df = df[df["timestamp"] != "timestamp"]

    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["data_volume"] = pd.to_numeric(df["data_volume"], errors="coerce").fillna(0)

    return df

df = load_logs()

# -----------------------------
# KPI Section
# -----------------------------
st.subheader("📌 Key Metrics")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", len(df))
col2.metric("Failed Logins", len(df[df["status"] == "failed"]))
col3.metric("Successful Logins", len(df[df["status"] == "success"]))
col4.metric("Data Access Events", len(df[df["action"] == "data_access"]))

# -----------------------------
# Login Activity Timeline
# -----------------------------
st.subheader("📈 Login Activity Over Time")

login_df = df[df["action"] == "login"]
timeline = login_df.groupby(login_df["timestamp"].dt.floor("min")).size()

fig, ax = plt.subplots()
timeline.plot(ax=ax)
ax.set_xlabel("Time")
ax.set_ylabel("Number of Events")
st.pyplot(fig)

# -----------------------------
# Success vs Failed
# -----------------------------
st.subheader("✅ Success vs ❌ Failed Logins")

status_counts = df["status"].value_counts()

fig2, ax2 = plt.subplots()
status_counts.plot(kind="bar", ax=ax2)
ax2.set_xlabel("Status")
ax2.set_ylabel("Count")
st.pyplot(fig2)

# -----------------------------
# Brute Force Detection
# -----------------------------
st.subheader("🚨 Brute Force Alerts")

FAILED_THRESHOLD = 3
TIME_WINDOW = timedelta(minutes=5)

brute_alerts = []

for user in df["username"].unique():
    user_logs = df[
        (df["username"] == user) &
        (df["status"] == "failed")
    ].sort_values("timestamp")

    for i in range(len(user_logs)):
        start = user_logs.iloc[i]["timestamp"]
        end = start + TIME_WINDOW

        attempts = user_logs[
            (user_logs["timestamp"] >= start) &
            (user_logs["timestamp"] <= end)
        ]

        if len(attempts) >= FAILED_THRESHOLD:
            brute_alerts.append({
                "User": user,
                "Failed Attempts": len(attempts),
                "Start Time": start,
                "End Time": attempts.iloc[-1]["timestamp"]
            })
            break

if brute_alerts:
    st.dataframe(pd.DataFrame(brute_alerts))
else:
    st.success("No brute force attacks detected")

# -----------------------------
# Geo-Anomaly Detection
# -----------------------------
st.subheader("🌍 Geo-Anomaly Alerts")

geo_alerts = []

for user in df["username"].unique():
    locations = df[df["username"] == user]["location"].unique()
    if len(locations) > 1:
        geo_alerts.append({
            "User": user,
            "Locations": ", ".join(locations)
        })

if geo_alerts:
    st.dataframe(pd.DataFrame(geo_alerts))
else:
    st.success("No geo anomalies detected")

# -----------------------------
# Data Exfiltration Detection
# -----------------------------
st.subheader("📦 Data Exfiltration Alerts")

DATA_THRESHOLD = 200  # MB

exfiltration_df = df[df["data_volume"] >= DATA_THRESHOLD]

if not exfiltration_df.empty:
    st.dataframe(
        exfiltration_df[
            ["timestamp", "username", "ip_address", "data_volume"]
        ]
    )
else:
    st.success("No suspicious data exfiltration detected")

# -----------------------------
# Raw Logs Viewer
# -----------------------------
with st.expander("📄 View Raw Logs"):
    st.dataframe(df)
