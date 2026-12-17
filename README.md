# ScamGuard AI

**ScamGuard AI** is a full-stack, multi-modal AI Scam Detection System that analyzes **raw text/SMS**, **voice notes (`.mp3`, `.wav`, `.ogg`)**, and **URLs** to generate explainable `0–100` risk assessments.

---

## Architecture Overview

```text
scamguard-ai/
├── backend/
│   ├── main.py                              # FastAPI Ingestion & Orchestration API (POST /api/analyze)
│   ├── config.py                            # Pydantic Settings (.env loader)
│   ├── requirements.txt                     # Python dependencies
│   ├── schemas/
│   │   └── response.py                      # Structured output & API response schemas
│   ├── services/
│   │   ├── extractor.py                     # Audio-to-text (faster-whisper + fallback) & safe URL expander
│   │   ├── scorer.py                        # Calibrated 0–100 risk aggregator + security override rules
│   │   └── analyzers/
│   │       ├── url_analyzer.py              # Engine A: Levenshtein typosquatting, homoglyphs, TLDs, obfuscation
│   │       ├── reputation_analyzer.py       # Engine B: WHOIS domain age, SSL check, Safe Browsing / VT hooks
│   │       └── nlp_analyzer.py              # Engine C: Gemini 2.5 Flash structured social-engineering analyzer
│   └── tests/
│       └── test_pipeline.py                 # End-to-end API & scoring tests
├── frontend/
│   ├── src/
│   │   ├── App.tsx                          # Multi-modal dashboard, tabs, presets, and results view
│   │   ├── types.ts                         # TypeScript interfaces matching API response
│   │   └── components/
│   │       ├── RiskGauge.tsx                # Animated 0–100 SVG risk gauge & tier badge
│   │       ├── AnnotatedText.tsx            # Inline phrase highlighter for text & transcripts
│   │       └── UrlBreakdownCards.tsx        # Domain metadata, typosquatting, SSL & age cards
│   ├── package.json
│   └── vite.config.ts
└── .env.example                             # Environment variables template
```

### Analysis Pipeline (`POST /api/analyze`)
1. **Extraction Layer (`services/extractor.py`):**
   - Transcribes `.mp3`, `.wav`, and `.ogg` uploads via `faster-whisper` (with OpenAI Whisper API and lightweight mock fallback when running without local model weights).
   - Extracts URLs using regex + `tldextract` and safely expands URL shorteners (`bit.ly`, `tinyurl.com`, etc.) via non-executing HTTP `HEAD` requests with strict timeouts and SSRF IP checks.
2. **Parallel Analysis Layer (`asyncio.gather`):**
   - **Engine A (`url_analyzer.py`):** Detects brand typosquatting via Levenshtein distance & homoglyph normalization, IP hostnames, deep subdomains, suspicious TLDs (`.xyz`, `.top`, `.click`), and `@` / percent-encoding obfuscation.
   - **Engine B (`reputation_analyzer.py`):** Queries `python-whois` for newly registered domains (`< 30 days`), checks SSL/TLS availability, and invokes Google Safe Browsing v4 / VirusTotal v3 when configured (falling back to heuristics when keys are absent).
   - **Engine C (`nlp_analyzer.py`):** Uses Google Gemini (`gemini-2.5-flash`) with Pydantic structured outputs to evaluate urgency, authority impersonation, fear tactics, credential harvesting, and gift-card/financial demands (with a deterministic heuristic analyzer fallback when `GEMINI_API_KEY` is unset).
3. **Risk Aggregation & Override (`services/scorer.py`):**
   - Produces a calibrated `0–100` score (`0–29` Low Risk, `30–69` Suspicious, `70–100` High Risk).
   - Enforces mandatory security override: any confirmed typosquatted or malicious URL forces the overall score to **`>= 75` (High Risk)** regardless of benign surrounding text.

---

## Setup & Running Locally

### 1. Environment Configuration
Copy `.env.example` to `.env` in the repository root (or `backend/.env`) and add your keys if available:
```bash
cp .env.example .env
```
- `GEMINI_API_KEY`: Enables `gemini-2.5-flash` structured social-engineering reasoning (falls back to heuristic NLP if omitted).
- `SAFE_BROWSING_API_KEY`: Optional Google Safe Browsing v4 API key.
- `VIRUSTOTAL_API_KEY`: Optional VirusTotal v3 API key.
- `OPENAI_API_KEY`: Optional OpenAI Whisper API fallback for audio transcription.

### 2. Backend Setup (`/backend`)
```bash
cd backend
python -m venv .venv

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

python -m pip install -r requirements.txt
# Optional: if your Python/OS supports faster-whisper locally:
# python -m pip install faster-whisper

python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```
Backend API will be available at `http://localhost:8000` (Swagger docs at `http://localhost:8000/docs`).

### 3. Frontend Setup (`/frontend`)
```bash
cd frontend
npm install
npm run dev
```
Frontend dashboard will open at `http://localhost:5173` (proxying `/api` and `/health` to `http://127.0.0.1:8000`).

---

## Running Tests & Verification
Run the backend test suite:
```bash
cd backend
python -m pytest -v
```
