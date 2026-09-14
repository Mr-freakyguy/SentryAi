# SentryAI — Setup & Demo Guide for Presenters

This guide takes you from a blank Windows/Mac laptop all the way to running the live demo in front of evaluators. Follow it top to bottom — no prior Linux experience needed.

Repo: **https://github.com/Mr-freakyguy/SentryAI**

---

## Part 1: Install VirtualBox + Ubuntu

### 1a. Download and install VirtualBox
1. Go to https://www.virtualbox.org/wiki/Downloads
2. Download the version for your OS (Windows/Mac/Linux host)
3. Run the installer, accept defaults, finish installation

### 1b. Get an Ubuntu VM (easiest option — pre-built image)
Instead of installing Ubuntu from scratch, use a ready-made VM image:
1. Go to https://www.osboxes.org/ubuntu/
2. Download the **VirtualBox (.vdi)** image for a recent Ubuntu version
3. Open **VirtualBox Manager** → **New**
4. Name it (e.g. `SentryAI-Ubuntu`), select **Linux** / **Ubuntu (64-bit)**
5. Set **Base Memory to at least 3072 MB (3 GB)** — this matters, low memory can crash the VM during the demo
6. When asked for a hard disk, choose **"Use an existing virtual hard disk file"** and select the `.vdi` you downloaded
7. Click **Create**, then **Start** the VM
8. Default login for osboxes images is usually `osboxes` / `osboxes.org` (check the download page — it's listed there)

> Alternative: if you'd rather install Ubuntu fresh, download the ISO from https://ubuntu.com/download/desktop and use VirtualBox's guided install instead of steps 3-7 above.

---

## Part 2: Initial Setup Inside the VM

Open a terminal in Ubuntu (`Ctrl+Alt+T` or search for "Terminal").

```bash
sudo apt update
sudo apt install -y python3 python3-pip git tcpdump hping3 iptables
```

You'll be asked for your Ubuntu password (the one you use to log into the VM) — type it, it won't show on screen, just press Enter after.

---

## Part 3: Clone the Repo

```bash
cd ~
git clone https://github.com/Mr-freakyguy/SentryAI.git
cd SentryAI
```

This repo **already includes a retrained model** (`X_train.csv`/`y_train.csv` were trained on real captured attack traffic) — so you don't need to redo any data capture. You can skip straight to Part 5 (Live Demo) if you're short on time.

---

## Part 4: Python Environment Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install scapy scikit-learn pandas numpy rich streamlit
```

You'll see `(venv)` appear at the start of your terminal prompt once it's active. **Every time you open a new terminal**, run `source venv/bin/activate` again before running any Python commands.

---

## Part 5: Live Demo (Do This Exact Sequence)

You'll need **4 terminal windows** open in Ubuntu, all navigated to `~/SentryAI` with the venv activated.

### Terminal 1 — victim server
```bash
cd ~
mkdir -p victim_site && cd victim_site
python3 -m http.server 8080
```
Leave this running for the whole demo.

### Terminal 2 — packet capture
```bash
cd ~/SentryAI
sudo tcpdump -i lo -w live_demo.pcap
```
Leave this running until told to stop it below.

### Terminal 3 — launch the simulated attack
```bash
sudo hping3 -S -p 8080 -c 3000 --faster 127.0.0.1
```
⚠️ **Important:** use `-c 3000` (a capped packet count), **not** `--flood`. An uncapped flood can generate tens of millions of packets and crash the VM from memory exhaustion — this happened during testing. `-c 3000 --faster` sends exactly 3000 packets fast, then stops on its own automatically.

Wait for it to finish (a few seconds), then go to **Terminal 2** and press `Ctrl+C` to stop the capture.

### Terminal 4 — run detection
```bash
cd ~/SentryAI
source venv/bin/activate
python3 "4. ddosdetect.py" live_demo.pcap
cat Prediction.txt
```
You should see output like:
```
src,dst,prediction
127.0.0.1,127.0.0.1,benign
127.0.0.1,127.0.0.53,malicious
127.0.0.53,127.0.0.1,malicious
```

### Terminal 4 — run isolation
```bash
sudo venv/bin/python3 isolate.py
```
> Note the exact command: `sudo venv/bin/python3`, not `sudo python3`. Using plain `sudo python3` runs the *system* Python instead of your venv's Python, which doesn't have `pandas` installed, and will error with `ModuleNotFoundError: No module named 'pandas'`.

You should see something like:
```
127.0.0.1 flagged but whitelisted — skipping
Blocked 127.0.0.53
```

### Terminal 4 — confirm the block
```bash
sudo iptables -L INPUT -v -n
```
You should see a `DROP` rule listed for the malicious IP. This is your proof the isolation worked.

---

## Part 6: What's in `whitelist.txt`

The repo's `whitelist.txt` already contains `127.0.0.1` — this prevents the tool from accidentally blocking your own machine's loopback address (which happened during testing and had to be manually undone with `sudo iptables -D INPUT -s 127.0.0.1 -j DROP`). Don't remove this entry.

---

## Part 7 (Optional): The Live Dashboard

If you want a visual dashboard running alongside the terminal demo:

```bash
cd ~/SentryAI
source venv/bin/activate
streamlit run dashboard.py
```

Open the URL it prints (usually `http://localhost:8501`) in the VM's browser. It shows the latest predictions, currently blocked IPs, and the activity log — good to have open on a second screen/window during presentation for visual impact.

---

## Part 8: Troubleshooting

| Problem | Fix |
|---|---|
| `Permission denied` on tcpdump/hping3/iptables | Prefix the command with `sudo` |
| `ModuleNotFoundError: No module named 'pandas'` when running `isolate.py` | You used `sudo python3` instead of `sudo venv/bin/python3` — sudo was using system Python, not the venv |
| VM freezes / "Virtual Terminal Stopped, device memory nearly full" | You (or a script) generated too many packets. Never use `hping3 --flood` without a cap — always use `-c <number>` |
| `git push` fails with "could not resolve host" | VM has no internet — check VirtualBox network settings are set to NAT, or run `ping -c 3 google.com` to confirm connectivity |
| Model predicts everything as benign | Make sure you're using the repo's included `X_train.csv`/`y_train.csv` (already retrained) — don't swap in the original repo's stale bundled data |
| Your own IP (127.0.0.1) gets blocked | Check `whitelist.txt` includes `127.0.0.1`; if it's already blocked, run `sudo iptables -D INPUT -s 127.0.0.1 -j DROP` to remove it |

---

## Part 9: What to Say During the Presentation

**Problem statement:** DDoS attacks overwhelm servers with malicious traffic; most academic tools only detect, they don't respond. Traditional defenses (static rate limits, fixed thresholds) can't adapt and generate false positives.

**What SentryAI does:**
1. Captures live network traffic
2. Extracts flow-level statistical features (packet rate, protocol mix, TCP flag ratios)
3. Classifies each flow as benign/malicious using a Random Forest model **retrained on real captured traffic** (not just a static public dataset)
4. Automatically isolates malicious IPs at the firewall level (`iptables`), with a whitelist safeguard so trusted addresses are never blocked
5. Displays everything live on a dashboard, with an activity log for auditability

**If asked "what's your original contribution vs. the base tool":**
- Base classifier + pcap feature extraction → adapted from an open-source repo (cite it honestly if asked)
- Real-traffic retraining pipeline, automated firewall isolation, whitelist safety mechanism, severity awareness, logging, and the live dashboard → built on top as the project's own contribution

---

You're demo-ready. Run through this sequence once yourself before presenting — familiarity with the 4-terminal flow matters more than memorizing every command.
