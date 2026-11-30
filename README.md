# ScamShield AI

**Scam & phishing detector for messages, URLs and screenshots – a transparent rule-based engine that runs 100 % in your browser, with an optional server-side AI mode.**

![status](https://img.shields.io/badge/status-working%20prototype-blue) ![tests](https://img.shields.io/badge/tests-vitest-green) ![license](https://img.shields.io/badge/license-MIT-green)

**Status:** working prototype / educational project. Detection is heuristic – it is **not** a guarantee that something is safe.

**Live demo:** https://khalaf780.github.io/scamshield-ai/ *(the hosted demo runs in offline "demo mode": no keys, no network calls for analysis)*

## Screenshots

Add screenshots to `docs/screenshots/` and reference them here, e.g. `![Analyzer](docs/screenshots/analyzer.png)`.

## Features

- **Message analysis** – keyword weighting (high / medium / low risk phrases), regex patterns for common scam types (OTP, prize, money transfer, account threat, identity theft, fake verification), ALL-CAPS / exclamation-mark pressure cues, and URLs found inside the text.
- **URL analysis** – URL shorteners, suspicious TLDs, brand-impersonation patterns, leet-speak look-alike domains (`g00gle`), HTTP vs HTTPS, raw IP hosts, excessive sub-domains; a small allow-list of well-known domains.
- **Screenshot analysis** – text is extracted **in the browser** with `tesseract.js` (English) and then scored by the same rules.
- **Two engines, clearly labelled** – the UI shows an **`Offline rules`** or **`AI-assisted`** badge on the input panel and on every result.
  - *Offline rules* (default, [`src/lib/ruleEngine.ts`](src/lib/ruleEngine.ts)): deterministic, no network, no API key.
  - *AI-assisted* (optional): the browser posts to a same-origin serverless endpoint that calls Gemini (`gemini-2.5-flash` by default). If the endpoint fails, the app falls back to the offline result and says so.
- **Demo dashboard** – the "Threat Dashboard" section uses **static sample numbers** and is labelled *DEMO DATA* in the UI. It does not reflect real detections.
- **Tests** – Vitest unit tests for the rule engine, the API input validation / rate limiter, and the UI components.

## Tech stack

| Area | Tools |
|---|---|
| UI | React 18, TypeScript, Vite, Tailwind CSS, shadcn/ui (Radix) |
| OCR | tesseract.js (in-browser) |
| AI (optional) | Google Gemini via a Vercel serverless function (`api/analyze.ts`) or a Supabase Edge Function |
| Tests / CI | Vitest, Testing Library, GitHub Actions |
| Hosting | GitHub Pages (demo mode) or Vercel (demo mode + optional AI) |

## Architecture

```mermaid
flowchart LR
  U[Browser UI] -->|always| R[Offline rule engine<br/>src/lib/ruleEngine.ts]
  U -->|OCR for screenshots| T[tesseract.js in browser]
  T --> R
  U -.->|optional AI toggle<br/>VITE_ENABLE_AI=true| A[/api/analyze<br/>Vercel function/]
  A -->|GEMINI_API_KEY from env| G[Gemini API]
  U -.->|alternative endpoint| S[Supabase Edge Function<br/>supabase/functions/analyze]
  S -->|GEMINI_API_KEY from secrets| G
```

Security design of the AI path: the key exists **only** in server environment variables; the browser never receives it. `api/analyze.ts` validates the body (type, length limits, image MIME / base64), strips control and bidi characters, applies a per-IP rate limit (default 10 req/min, in-memory and best-effort per serverless instance), treats user content as untrusted data in the prompt, and never forwards upstream error details.

## Project structure

```
api/analyze.ts            Vercel serverless function (optional AI mode)
api/_lib/validate.ts      input validation, sanitising, rate limiter (unit-tested)
src/lib/ruleEngine.ts     offline rule-based detector
src/lib/analysisClient.ts offline/AI orchestration + fallback
src/lib/scamDetector.ts   shared types, example messages, demo dashboard data
src/components/           UI (input panel, result panel, gauge, dashboard)
supabase/functions/analyze  alternative edge function (rules + optional Gemini)
vercel.json               Vercel config
.github/workflows/        ci.yml (typecheck, test, build) and pages.yml (GitHub Pages)
```

## Getting started

```powershell
npm install
npm run dev          # http://localhost:8080  (demo mode, no configuration needed)
npm test             # vitest
npm run typecheck
npm run build        # production build into dist/
```

### Deploy – GitHub Pages (demo mode)

1. Push the repo, then in *Settings → Pages* choose **GitHub Actions** as the source.
2. `.github/workflows/pages.yml` builds with `VITE_BASE=/<repo-name>/` and deploys. No secrets needed.
3. Local equivalent: `$env:VITE_BASE="/scamshield-ai/"; npm run build`.

### Deploy – Vercel (demo mode, optionally AI)

1. Import the repo in Vercel (framework preset: Vite; `vercel.json` is included).
2. Demo mode works immediately.
3. For AI mode set these in *Project Settings → Environment Variables*: `GEMINI_API_KEY` (server only) and `VITE_ENABLE_AI=true`, then redeploy. The UI then shows an "AI-assisted analysis" checkbox.

### Alternative: Supabase Edge Function

```powershell
supabase functions deploy analyze --project-ref <your-project-ref> --no-verify-jwt
supabase secrets set GEMINI_API_KEY=your-key ALLOWED_ORIGIN=https://your-site.example --project-ref <your-project-ref>
```

Then build the site with `VITE_ENABLE_AI=true` and `VITE_AI_ENDPOINT=https://<your-project-ref>.functions.supabase.co/analyze`. Integration tests for the function: `SUPABASE_FUNCTION_URL=<url> deno test --allow-net --allow-env supabase/functions/analyze/index.test.ts`.

## Configuration

See [`.env.example`](.env.example).

| Variable | Where | Purpose |
|---|---|---|
| `VITE_ENABLE_AI` | build time (public) | show the optional AI toggle; default `false` |
| `VITE_AI_ENDPOINT` | build time (public) | AI endpoint, default `/api/analyze` |
| `VITE_BASE` | build time | base path, e.g. `/scamshield-ai/` for GitHub Pages |
| `GEMINI_API_KEY` | **server only** | Gemini key for `api/analyze.ts` / edge function |
| `GEMINI_MODEL`, `RATE_LIMIT_PER_MINUTE`, `ALLOWED_ORIGIN` | server only | optional tuning |

> Never prefix secrets with `VITE_` – those values are embedded in the public bundle.

## Limitations

- Rule-based scoring is heuristic and English-centric; expect false positives and negatives.
- OCR is English only and downloads its language data from a CDN on first use.
- The in-memory rate limiter is per serverless instance; use a shared store or platform firewall rules for strict limits.
- In AI mode, the submitted text/image is sent to your server and then to Google's Gemini API.

## Roadmap

- Arabic keyword rules and OCR language selection.
- Persistent, real analytics (opt-in) instead of demo numbers.
- Shared-store rate limiting; richer URL reputation checks.

## License

MIT – see [LICENSE](LICENSE).

## Author

**Mahmoud Ahmed Khalaf** – [LinkedIn](https://www.linkedin.com/in/mahmoudakhalaf)

