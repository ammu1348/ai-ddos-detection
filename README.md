# Aegis AI Overwatch — AI DDoS Detection

Live demo: https://aegis-ai-overwatch.onrender.com

AI-powered network security dashboard: XGBoost detects attacks, a threat
engine adds context, and a security agent makes the final decision.

![Aegis AI Overwatch dashboard](AI-DDoS-Project/docs/screenshots/dashboard.png)

## Run locally
```powershell
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 — you will see the login page first.

## Login
Demo login (for college demo only):
- Email: `admin@aegis.local`
- Password: `aegis-demo`

Change it before sharing publicly: copy `.env.example` to `.env` and set
`ADMIN_EMAIL`, `ADMIN_PASSWORD` and `SECRET_KEY`. Never commit `.env`
and never hardcode real email/passwords in code.

Dashboard (`/`) and all `/api/*` routes require login. Use the Logout
button in the dashboard header to sign out.

## Notes
- Model (`models/`), dataset (`dataset/`) and logs are kept out of Git
  because they are large; keep them locally for the full demo.
- Live traffic shown in the dashboard comes from the local monitor logs.

## Deploy on Render (free) — live link

The trained model (`models/`) and dataset are large and kept out of
Git, so the deployed site runs in **replay mode**: login and dashboard
work fully, and instead of random traffic the dashboard cycles through
a fixed set of **labelled test samples**, one row every 3 seconds,
with a "REPLAY MODE" banner. Traffic, incidents, stats and counts are
all derived from the same replay window, so the panels agree. CSV
analysis explains that the model is not deployed. Locally, with
`models/` present, real mode is unchanged.

Honesty about the bundled samples: `data/replay_samples.json`
(120 rows: 66 benign, 54 attack — SYN Flood, UDP Flood, HTTP Flood,
Slowloris) is a **synthetic** labelled set built from documented
feature ranges. It is not captured traffic and not rows from the
training dataset, and its stored `attack_probability` values are
illustrative sample scores, not live model inference.

To replay real test rows instead, drop a CSV at
`data/replay_samples.csv` — it is picked up automatically. Columns:
`label, attack_type, source_ip, source_port, destination_ip,
destination_port, protocol, packet_count, byte_count, duration_s,
attack_probability` (CICFlowMeter-style names like `Source IP`,
`Total Fwd Packets`, `Flow Duration` also work; see
`data/replay_samples.example.csv` and `src/replay.py`). Ideally the
probability column is scored by the trained model; without it, a
label-derived placeholder is used and flagged as such.

Manual setup (recommended):
1. Push this repo to GitHub.
2. Render dashboard -> **New -> Web Service** -> connect the repo.
3. Settings:
   - **Root Directory:** `AI-DDoS-Project`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT`
   - **Instance Type:** Free
   - **Health Check Path:** `/health`
4. Environment variables (Render -> Environment):
   - `ADMIN_EMAIL` — your admin email
   - `ADMIN_PASSWORD` — your admin password (never commit it)
   - `SECRET_KEY` — any long random string
   - `DEMO_MODE` — `1` (enables labelled replay; `REPLAY_MODE=1` also works)
   - Optional: `REPLAY_INTERVAL_SECONDS` (default `3`), `REPLAY_WINDOW` (default `120`)
5. Deploy. First build takes a few minutes; free instances sleep
   after inactivity, so the first open can take ~1 minute.

A `render.yaml` Blueprint file is included; copy it to the repo
root if you prefer Blueprint deploys.

## Measured results (retrain, 13 Dec 2026)

Dataset: CIC-DDoS2019 (Kaggle mirror `dhoogla/cicddos2019`, cleaned
parquet, 77 flow features, no IP/port/timestamp leakage columns).
Training files merged, duplicates and inf/NaN rows removed:
**121,676 rows** (76,575 attack / 45,101 benign). Scripts:
`download_dataset.py`, `prepare_data.py`, `train_compare.py`,
`test_unseen.py`, `train_final.py`.

Model comparison (80/20 stratified split):

| Model | Precision | Recall | F1 | False positive rate | Fit time |
|---|---|---|---|---|---|
| Logistic Regression | 0.9971 | 0.9950 | 0.9961 | 0.0049 | 3.4s |
| Random Forest | 0.9999 | 0.9993 | 0.9996 | 0.0002 | 14.5s |
| **XGBoost (chosen)** | 0.9999 | 0.9993 | 0.9996 | 0.0001 | 6.3s |

Unseen-attack test (XGBoost trained on training-day files only,
tested on testing-day files; recall = attacks caught):

| Testing file | Recall | F1 | FPR |
|---|---|---|---|
| DNS (unseen) | 0.9406 | 0.9684 | 0.0023 |
| NTP (unseen) | 0.9969 | 0.9984 | 0.0008 |
| TFTP (unseen) | 0.9985 | 0.9992 | 0.0005 |
| SNMP (unseen) | 0.9993 | 0.9989 | 0.0031 |
| LDAP | 0.9965 | 0.9958 | 0.0050 |
| MSSQL | 0.9995 | 0.9993 | 0.0032 |
| NetBIOS | 0.9950 | 0.9966 | 0.0006 |
| UDP | 0.9999 | 0.9998 | 0.0015 |
| Syn (testing day) | 0.3865 | 0.5560 | 0.0053 |
| UDPLag (testing day) | 0.3352 | 0.5021 | 0.0003 |

Honest limitation: the model generalises well to unseen reflection
attacks (DNS/NTP/TFTP/SNMP) but drops sharply on testing-day Syn and
UDPLag traffic, whose flow statistics differ from the training day.
This distribution shift is the main known weakness; retraining with
testing-day-style Syn/UDPLag data is future work.

## PCAP analysis, alerts, explanations

- `POST /api/upload-pcap` (login required, 10 MB limit): upload a
  `.pcap`/`.pcapng`; flows are extracted with the same feature
  extractor as live capture (`src/pcap_analysis.py`), scored by the
  model, and every alert (probability >= 0.5) is saved.
- Alerts are stored in SQLite (`aegis.db`, `src/incidents_db.py`)
  with severity (critical >= 0.95, high >= 0.80, medium >= 0.50)
  and a SHAP explanation of the top contributing features.
  `GET /api/incidents-db` lists saved incidents.
- Simulated mitigation only: the security agent recommends actions
  (rate-limit / block) in the dashboard; nothing is enforced on a
  real network. Test only on your own lab traffic.
