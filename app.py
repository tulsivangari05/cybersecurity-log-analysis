from flask import Flask, render_template, request, redirect, url_for, session
import csv
from datetime import datetime
import os
import random
import pandas as pd
import lancedb

app = Flask(__name__)
app.secret_key = "super-secret-key"   # required for sessions

# -----------------------------
# Paths
# -----------------------------
LOG_FILE = "data/auth_logs.csv"
DB_PATH = "db/users_db"

# -----------------------------
# Ensure folders & log file
# -----------------------------
os.makedirs("data", exist_ok=True)
os.makedirs("db", exist_ok=True)

if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "timestamp",
            "username",
            "ip_address",
            "machine",
            "action",
            "status",
            "location",
            "data_volume"
        ])

# -----------------------------
# LanceDB setup
# -----------------------------
db = lancedb.connect(DB_PATH)

if "users" in db.table_names():
    users_table = db.open_table("users")
else:
    users_table = db.create_table(
        "users",
        pd.DataFrame({
            "username": pd.Series(dtype="string"),
            "password": pd.Series(dtype="string"),
            "created_at": pd.Series(dtype="string")
        })
    )

# -----------------------------
# Utility: Append log
# -----------------------------
def append_log(username, status, ip, action="login", data_volume=0):
    with open(LOG_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            username,
            ip,
            "WEB-APP",
            action,
            status,
            random.choice(["India", "USA", "Germany", "Russia"]),
            data_volume
        ])

# -----------------------------
# Signup
# -----------------------------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    message = None

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        df = users_table.to_pandas()

        if username in df["username"].values:
            message = "User already exists"
        else:
            users_table.add(pd.DataFrame([{
                "username": username,
                "password": password,
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }]))
            message = "Signup successful! Please login."

    return render_template("signup.html", message=message)

# -----------------------------
# Login
# -----------------------------
@app.route("/", methods=["GET", "POST"])
def login():
    message = None

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        ip = request.remote_addr or "127.0.0.1"

        df = users_table.to_pandas()

        if username in df["username"].values:
            stored_password = df.loc[df["username"] == username, "password"].values[0]

            if password == stored_password:
                session["user"] = username
                append_log(username, "success", ip)
                return redirect(url_for("home"))
            else:
                append_log(username, "failed", ip)
                message = "Incorrect password"
        else:
            append_log(username, "failed", ip)
            message = "User not found"

    return render_template("login.html", message=message)

# -----------------------------
# Home
# -----------------------------
@app.route("/home")
def home():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("home.html", user=session["user"])

# -----------------------------
# Simulated Data Download
# -----------------------------
@app.route("/download")
def download():
    if "user" not in session:
        return redirect(url_for("login"))

    ip = request.remote_addr or "127.0.0.1"
    data_size = random.choice([10, 50, 200, 500])

    append_log(session["user"], "success", ip,
               action="data_access", data_volume=data_size)

    return f"Downloaded {data_size} MB of data"

# -----------------------------
# Dashboard
# -----------------------------
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))

    df = pd.read_csv(LOG_FILE)

    if df.empty:
        return render_template("dashboard.html", logs=[], show_graph=None)

    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["data_volume"] = pd.to_numeric(df["data_volume"], errors="coerce").fillna(0)

    # Alerts
    brute_alerts = []
    for user, count in df[df["status"] == "failed"].groupby("username").size().items():
        if count >= 3:
            brute_alerts.append({"user": user, "attempts": int(count)})

    geo_alerts = []
    for user, group in df.groupby("username"):
        locs = group["location"].unique()
        if len(locs) > 1:
            geo_alerts.append({"user": user, "locations": ", ".join(locs)})

    exfil_alerts = df[df["data_volume"] >= 200][
        ["timestamp", "username", "ip_address", "data_volume"]
    ].to_dict(orient="records")

    return render_template(
        "dashboard.html",
        logs=df.to_dict(orient="records"),
        brute_alerts=brute_alerts,
        geo_alerts=geo_alerts,
        exfil_alerts=exfil_alerts
    )


# -----------------------------
# Logout
# -----------------------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# -----------------------------
# Run app
# -----------------------------
if __name__ == "__main__":
    app.run(debug=True)
