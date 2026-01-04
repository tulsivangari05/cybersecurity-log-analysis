import pandas as pd
from datetime import timedelta

LOG_FILE = "data/auth_logs.csv"

# -----------------------------
# Load & Clean Logs
# -----------------------------
df = pd.read_csv(LOG_FILE)

df = df[df["timestamp"] != "timestamp"]

required_cols = [
    "timestamp", "username", "ip_address",
    "machine", "action", "status", "location", "data_volume"
]

df["data_volume"] = pd.to_numeric(
    df["data_volume"], errors="coerce"
).fillna(0)

df = df[required_cols]

df["machine"] = df["machine"].fillna("UNKNOWN")
df["location"] = df["location"].fillna("UNKNOWN")
df["timestamp"] = pd.to_datetime(df["timestamp"])

print("\nCleaned logs:")
print(df)

# -----------------------------
# 1️⃣ Brute Force Detection
# -----------------------------
print("\n🚨 Brute Force Detection Alerts:")

FAILED_THRESHOLD = 3
TIME_WINDOW = timedelta(minutes=5)

for user in df["username"].unique():
    user_logs = df[
        (df["username"] == user) &
        (df["status"] == "failed")
    ].sort_values("timestamp")

    for i in range(len(user_logs)):
        start_time = user_logs.iloc[i]["timestamp"]
        end_time = start_time + TIME_WINDOW

        attempts = user_logs[
            (user_logs["timestamp"] >= start_time) &
            (user_logs["timestamp"] <= end_time)
        ]

        if len(attempts) >= FAILED_THRESHOLD:
            print({
                "type": "Brute Force",
                "user": user,
                "failed_attempts": len(attempts),
                "start_time": start_time,
                "end_time": attempts.iloc[-1]["timestamp"]
            })
            break

# -----------------------------
# 2️⃣ Geo-Anomaly Detection
# -----------------------------
print("\n🌍 Geo-Anomaly Alerts:")

for user in df["username"].unique():
    user_logs = df[df["username"] == user]
    locations = user_logs["location"].unique()

    if len(locations) > 1:
        print({
            "type": "Geo Anomaly",
            "user": user,
            "locations": list(locations)
        })
        

print("\n📦 Data Exfiltration Alerts:")

data_logs = df[df["action"] == "data_access"]

for user in data_logs["username"].unique():
    user_data = data_logs[data_logs["username"] == user]

    if len(user_data) < 2:
        continue

    avg_volume = user_data["data_volume"].mean()
    last_volume = user_data.iloc[-1]["data_volume"]

    if last_volume > avg_volume * 3:
        print({
            "type": "Data Exfiltration",
            "user": user,
            "average_volume": avg_volume,
            "recent_volume": last_volume
        })

