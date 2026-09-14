import streamlit as st
import pandas as pd
import subprocess

st.set_page_config(page_title="SentryAI", layout="wide")
st.title("🛡️ SentryAI — Live DDoS Detection & Isolation Dashboard")

try:
    df = pd.read_csv("Prediction.txt")
    st.subheader("Latest Detection Results")
    st.dataframe(df, use_container_width=True)

    malicious = df[df["prediction"] == "malicious"]
    st.metric("Malicious flows detected", len(malicious))
except FileNotFoundError:
    st.warning("No Prediction.txt found yet — run ddosdetect.py first.")

st.subheader("Currently Blocked IPs (iptables)")
try:
    result = subprocess.run(["sudo", "iptables", "-L", "INPUT", "-v", "-n"],
                             capture_output=True, text=True)
    st.code(result.stdout)
except Exception as e:
    st.error(str(e))

st.subheader("Activity Log")
try:
    with open("sentryai.log") as f:
        st.text(f.read()[-2000:])
except FileNotFoundError:
    st.info("No log yet.")
