# Aegis AI Overwatch — AI DDoS Detection

AI-powered network security dashboard: XGBoost detects attacks, a threat
engine adds context, and a security agent makes the final decision.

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
Git, so the deployed site runs in **demo mode**: login and dashboard
work fully, traffic/incidents are simulated and clearly labelled
"DEMO MODE", and CSV analysis explains that the model is not
deployed. Locally, with `models/` present, real mode is unchanged.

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
   - `DEMO_MODE` — `1`
5. Deploy. First build takes a few minutes; free instances sleep
   after inactivity, so the first open can take ~1 minute.

A `render.yaml` Blueprint file is included; copy it to the repo
root if you prefer Blueprint deploys.
