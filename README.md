# Cybersecurity Agents - Multi-Agent MVP

This repository now hosts two agents in one FastAPI + web UI project:

- Agent 01: PhishGuard - Real-time phishing URL/email triage with heuristics plus Gemini-assisted summaries.
- Agent 02: VulnScan - Automated website vulnerability scanning with passive HTTP/TLS checks.

## Project Layout

```
backend/   # FastAPI app with agent orchestration and API routes
frontend/  # Static web client served by FastAPI
```

## Key Backend Modules

- `app/main.py` - FastAPI app and REST endpoints
- `app/services/phishguard_agent.py` - Agent 01 coordinator
- `app/services/detectors.py` - PhishGuard heuristic detectors
- `app/services/llm_client.py` - Gemini wrapper with fallback behavior
- `app/services/vulnscan_agent.py` - Agent 02 passive vulnerability scanner
- `app/config.py` - Settings loaded from environment (`PHISHGUARD_` prefix)

## Getting Started

1. Install dependencies
   ```bash
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. Configure environment (`backend/.env`)
   ```env
   PHISHGUARD_GEMINI_API_KEY=your-google-generative-ai-key
   PHISHGUARD_GEMINI_MODEL=gemini-2.5-pro-latest
   PHISHGUARD_ENVIRONMENT=development
   ```

3. Run server
   ```bash
   uvicorn app.main:app --reload
   ```

4. Open app

   Visit `http://localhost:8000/` and select the agent from the dropdown.

## API Endpoints

- `POST /api/v1/phishguard/scan`
  ```json
  { "input_type": "url", "content": "https://example.com/login" }
  ```

- `POST /api/v1/vulnscan/scan`
  ```json
  { "target_url": "https://example.com" }
  ```

## Agent 01: PhishGuard

1. User submits URL or raw email.
2. Service extracts domains/links and evaluates phishing heuristics.
3. Gemini summarizes findings (or fallback summary if no key).
4. API returns verdict + detector breakdown.

Checks include lookalike domains, spoofed email headers, HTTPS/certificate signals, domain age, and redirect chain behavior.

## Agent 02: VulnScan

1. User submits a website URL.
2. VulnScan fetches target and follows redirects.
3. It runs passive checks for:
   - response status behavior
   - HTTPS and redirect chain size
   - missing security headers
   - server technology disclosure headers
   - cookie `Secure` / `HttpOnly` flags
   - risky methods exposed by `OPTIONS`
4. API returns risk verdict and findings list.

## Testing Ideas

- Run PhishGuard on known benign and phishing-like URLs.
- Run VulnScan on sites you control and compare findings with expected headers/methods.
- Add unit tests that mock `httpx` responses for deterministic detector behavior.
