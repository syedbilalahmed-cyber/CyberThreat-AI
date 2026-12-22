# CyberThreat-AI

Full-stack threat-intelligence platform for analyzing URLs, domains, IP addresses, files, and file hashes with account-isolated MongoDB persistence, machine learning classification, multi-key VirusTotal v3 enrichment, and NVIDIA NIM AI analysis.

## Features

- **Unified Multi-Target Scanner:** Analyze URLs, domains, IPs, uploaded files (static inspection + VirusTotal upload/poll), and SHA-256/SHA-1/MD5 hashes.
- **ML + Threat Intelligence Pipeline:** Combines a trained `GradientBoostingClassifier` URL phishing model with VirusTotal v3 enrichment and sequential 3-key credit rotation before falling back to local ML scoring.
- **Account-Isolated Persistence:** MongoDB-backed authentication (`/api/auth/*`) using `bcrypt` password hashing, HTTP-only JWT cookies, and strictly account-scoped scan history, dashboard metrics, alerts, and reports.
- **API Key Authentication:** Generate and revoke per-user backend API keys (`ctai_...`, stored as SHA-256 hashes) usable via `X-API-Key` or `Authorization: Bearer <key>`.
- **AI Security Assistant:** Powered by NVIDIA NIM (`nvidia/nemotron-3.5-lightning-30b-a3b`) with optional OpenAI and Ollama fallbacks, pinned chat layout, and plain-text bulleted responses.
- **Interactive Analysis & Reports:** Threat topology graph, tailored Threat Education & Protection Guide per scan type, in-app VirusTotal vendor breakdown, and print-ready PDF/JSON report exports.
- **Responsive Light & Dark UI:** Built with React, TypeScript, Vite, Tailwind CSS, Recharts, and Framer Motion.

## Tech Stack

- **Frontend:** React, TypeScript, Vite, Tailwind CSS, React Router, Lucide React, Recharts, Framer Motion
- **Backend:** FastAPI, Uvicorn, Pydantic v2, httpx, scikit-learn, pandas, cryptography, PyMongo, bcrypt, PyJWT
- **Database:** MongoDB / MongoDB Atlas
- **Integrations:** VirusTotal API v3, NVIDIA NIM (optional OpenAI / Ollama)

## Local Setup

1. **Install frontend dependencies and build:**
   ```bash
   npm ci
   npm run build
   ```

2. **Install backend dependencies:**
   ```bash
   pip install -r backend/requirements.txt
   ```

3. **Configure environment variables:**
   Copy `backend/.env.example` to `backend/.env` and fill in your values:
   ```bash
   cp backend/.env.example backend/.env
   ```
   Required secrets in `backend/.env`:
   - `MONGODB_URI`
   - `JWT_SECRET`
   - `VIRUSTOTAL_API_KEY` (optional: `VIRUSTOTAL_API_KEY_2`, `VIRUSTOTAL_API_KEY_3`)
   - `NVIDIA_API_KEY` (optional fallback: `OPENAI_API_KEY`)

4. **Run the unified server:**
   ```bash
   cd backend
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```
   Open `http://127.0.0.1:8000` (API docs at `http://127.0.0.1:8000/docs`). On Windows, you can also run `start.bat` or `start.ps1`.

   For frontend hot-reload during development, run `npm run dev` in a separate terminal (Vite proxies `/api` to `http://127.0.0.1:8000`).

## Deploy on Render (Single Service)

This repository includes a multi-stage [`Dockerfile`](Dockerfile) and [`render.yaml`](render.yaml) Blueprint that builds the React frontend and serves both the SPA and FastAPI API from one Render URL (keeping HTTP-only auth cookies same-origin).

### Option A: Blueprint Deploy (Recommended)
1. Push this repository to GitHub.
2. In the [Render Dashboard](https://dashboard.render.com), click **New +** -> **Blueprint** and select `syedbilalahmed-cyber/CyberThreat-AI`.
3. Render reads `render.yaml` and prompts for the secret environment variables:
   - `MONGODB_URI`
   - `VIRUSTOTAL_API_KEY`
   - `VIRUSTOTAL_API_KEY_2`
   - `VIRUSTOTAL_API_KEY_3`
   - `NVIDIA_API_KEY`
   (`JWT_SECRET` and `SECRET_KEY` are auto-generated securely.)
4. Click **Apply**. Render builds the Docker image, checks `/health`, and publishes your live URL.

### Option B: Manual Web Service
1. In Render, click **New +** -> **Web Service** and connect the GitHub repo.
2. Set **Runtime** to `Docker`, **Health Check Path** to `/health`, and leave start command empty (the `Dockerfile` binds `0.0.0.0:${PORT}`).
3. Add the environment variables from `backend/.env.example` (set `ENVIRONMENT=production`, `DEBUG=False`, and `AUTH_COOKIE_SECURE=True`).

> **MongoDB Atlas Note:** Add `0.0.0.0/0` (or Render's outbound IPs) under **Network Access** in MongoDB Atlas so the deployed container can connect.

## API Documentation

- Interactive Swagger UI: `/docs`
- ReDoc: `/redoc`
- Validated OpenAPI spec: [`openapi.json`](openapi.json)
