import pandas as pd
import subprocess
import logging

logging.basicConfig(filename="sentryai.log", level=logging.INFO,
                     format="%(asctime)s %(message)s")

WHITELIST_FILE = "whitelist.txt"

def load_whitelist():
    try:
        with open(WHITELIST_FILE) as f:
            return set(line.strip() for line in f if line.strip())
    except FileNotFoundError:
        return set()

def block_ip(ip):
    subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
    print(f"Blocked {ip}")
    logging.info(f"BLOCKED {ip}")

def main():
    whitelist = load_whitelist()
    df = pd.read_csv("Prediction.txt")
    already_blocked = set()
    for _, row in df.iterrows():
        ip = row["src"]
        if row["prediction"] == "malicious" and ip not in already_blocked:
            if ip in whitelist:
                print(f"{ip} flagged but whitelisted — skipping")
                continue
            block_ip(ip)
            already_blocked.add(ip)

if __name__ == "__main__":
    main()
