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
