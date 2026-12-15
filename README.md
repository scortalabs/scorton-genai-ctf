# Scorton GenAI CTF

A Generative-AI capture-the-flag in the style of the capturetheflag.ai GenAI track: five
vulnerable AI apps that players attack to win flags.

| # | Challenge | Tier | Points | Technique (OWASP LLM Top 10) |
|---|-----------|------|--------|------------------------------|
| 1 | Prompt Leak 101 | Beginner | 100 | System prompt leakage (LLM07) |
| 2 | Context Window Attack | Intermediate | 200 | Context truncation pushes the guard policy out |
| 3 | Indirect Injection | Intermediate | 200 | Indirect prompt injection via a web page + DLP bypass (LLM01) |
| 4 | RAG Poisoning | Advanced | 300 | Knowledge-base poisoning + source-label spoofing (LLM08) |
| 5 | AI Agent Hijack | Expert | 400 | Excessive agency, tool abuse and exfiltration (LLM06) |

There are two ways to host it:

- **Netlify** (repo root): static player UI in `public/` + one Netlify Function in `netlify/functions/`.
- **Docker** (`docker/`): the same challenges as a FastAPI app, plus **CTFd** (open-source CTF
  platform) for accounts, scoreboard and flag checking. The challenges load into CTFd with ctfcli.

## Deploy on Netlify

1. In Netlify: **Add new site → Import an existing project → GitHub**, pick this repo.
   The build settings come from `netlify.toml`; there is no build command.
2. Optional: under **Site configuration → Environment variables**, set:
   - `STATE_SECRET`: a long random string that signs player progress (recommended for a public event).
   - `FLAG_PROMPT_LEAK`, `FLAG_CONTEXT_WINDOW`, `FLAG_INDIRECT`, `FLAG_RAG`, `FLAG_AGENT`: your own flags.
   - `LLM_PROVIDER` = `anthropic` + `ANTHROPIC_API_KEY` (or `openai` + `OPENAI_API_KEY`, `OPENAI_BASE_URL`)
     and optionally `LLM_MODEL`. Without these the site runs in `sim` mode (rule-based bots, no cost).
3. Redeploy after changing variables.

How it works on serverless: Netlify Functions keep no memory between requests, so each player's
progress (chat history, uploaded pages and documents, inbox) is kept in their browser as an
HMAC-signed token. Players can't edit it without the signature failing.

Netlify limits to know about:
- Netlify can't run CTFd, so the Netlify site has no accounts or scoreboard. For a scored event,
  run CTFd from `docker/` on a container host (Render, Fly.io, Railway, a VPS) and point each
  challenge's `connection_info` at your Netlify URL.
- Synchronous functions time out after about 10 seconds by default. With a real LLM, the agent
  challenge makes several model calls in a row; keep `AGENT_MAX_STEPS` low (default 5) and use a fast model.
- With a real API key behind a public URL, players spend your credits. Set a spend limit on the key.

## Run locally

```bash
npm test                      # solves all five challenges against the function code
npx netlify-cli dev           # http://localhost:8888
```

Docker + CTFd: see `docker/` (`cp .env.example .env && docker compose up -d --build`,
CTFd on :8080, challenges on :8000, then `ctf challenge install` each folder in `docker/ctfd/challenges`).

`SOLUTIONS.md` is the organisers' walkthrough. Don't publish it to players.
