# Demo: run a real attack and watch it get caught

One slice, end to end: **Run scenario** -> recorded Sysmon attack is replayed -> events saved in PostgreSQL -> **Logs** updates live -> Sigma catches it -> alert appears live on **Alerts**.
No LLM, Gate or Bouncer in this slice. Every page except Logs, Alerts and Run scenario still shows mock data.

## Start (3 terminals, from the repo root)

**1. Database**
```powershell
docker compose up -d postgres
```

**2. Backend** (first time: `python -m venv .venv`, `pip install -r requirements.txt`)
```powershell
cd backend
.\.venv\Scripts\Activate.ps1
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8010
```
Port 8010 is used because 8000 is often taken. Check: http://127.0.0.1:8010/health -> `{"status":"ok"}`.

**3. Frontend**
```powershell
cd frontend
npm install
copy .env.example .env.local
npm run dev
```
Open http://localhost:5173/settings. (`.env.local` sets `VITE_USE_MOCKS=false` and `VITE_API_URL=http://127.0.0.1:8010`. Delete it to go back to all-mock.)

## Show it

1. Open **Logs** (live tail on) and **Alerts** in two tabs or windows.
2. **Settings** -> Replay -> pick a scenario -> **Run scenario**.
3. About 8 seconds: log lines stream onto Logs. Lines behind an alert get a coral marker.
4. Alerts shows the Sigma hit within seconds. A `fallback` tag means a stand-in check raised it because that Sigma rule does not load yet. Anomaly shows "–" (no ML model yet).

| Scenario | What you see |
|---|---|
| `T1003.001` Credential dumping | medium LSASS alert, then a high Comsvcs alert near the end |
| `T1059` Encoded PowerShell | one high `fallback` alert merging many hits |
| `T1021.002` PsExec | low `fallback` alert |

Prefer these three. `T1033`, `T1053.005` and `T1055` also raise extra alerts from the Atomic Red Team test harness in the recordings (encoded PowerShell, whoami, LSASS access). They are real hits, not errors.

## If something is off

- **Run scenario says "Can't reach the API"**: backend not running, or `VITE_API_URL` does not match its port. Restart `npm run dev` after editing `.env.local`.
- **Nothing streams in**: the socket is `ws://127.0.0.1:8010/api/v1/ws/events`; check the browser console. CORS allows `localhost:5173` and `127.0.0.1:5173`.
- **Start clean** (empty Logs and Alerts):
  ```powershell
  docker exec project-drishti-postgres-1 psql -U drishti -d drishti -c "TRUNCATE alerts, logs CASCADE;"
  ```
- **Tests**: `cd backend; .\.venv\Scripts\python.exe -m pytest -q` (about 40 s; needs the Postgres container).
