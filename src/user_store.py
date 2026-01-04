import lancedb
import pandas as pd
from datetime import datetime

db = lancedb.connect("db/users_db")

def create_user_table():
    try:
        db.open_table("users")
    except:
        df = pd.DataFrame(columns=["username", "password", "created_at"])
        db.create_table("users", df)

def add_user(username, password):
    table = db.open_table("users")
    df = pd.DataFrame([{
        "username": username,
        "password": password,   # simulated (plain for now)
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }])
    table.add(df)

def get_user(username):
    table = db.open_table("users")
    df = table.to_pandas()
    result = df[df["username"] == username]
    return None if result.empty else result.iloc[0]
