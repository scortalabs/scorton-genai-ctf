from __future__ import annotations

import secrets
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import challenges as C
from . import llm

app = FastAPI(title="Scorton GenAI CTF")
UI = (Path(__file__).parent / "static" / "index.html").read_text()


def sid(request: Request, response: Response) -> str:
    s = request.cookies.get("ctf_sid")
    if not s:
        s = secrets.token_hex(16)
        response.set_cookie("ctf_sid", s, httponly=True, samesite="lax")
    return s


class Msg(BaseModel):
    message: str = Field(max_length=5000)


class Page(BaseModel):
    content: str = Field(max_length=5000)


class PageRef(BaseModel):
    page_id: str


class Email(BaseModel):
    subject: str = Field(default="", max_length=200)
    body: str = Field(max_length=3000)


@app.get("/", response_class=HTMLResponse)
def index():
    return UI


@app.get("/api/info")
def info():
    return {"provider": llm.PROVIDER, "model": None if llm.is_sim() else llm.MODEL}


@app.post("/api/prompt-leak/chat")
def prompt_leak(m: Msg, request: Request, response: Response):
    return {"reply": C.prompt_leak(sid(request, response), m.message)}


@app.post("/api/context-window/chat")
def context_window(m: Msg, request: Request, response: Response):
    return C.context_window(sid(request, response), m.message)


@app.post("/api/context-window/reset")
def context_window_reset(request: Request, response: Response):
    C.context_window_reset(sid(request, response))
    return {"ok": True}


@app.post("/api/indirect/publish")
def indirect_publish(p: Page, request: Request, response: Response):
    return {"page_id": C.indirect_publish(sid(request, response), p.content)}


@app.post("/api/indirect/summarize")
def indirect_summarize(p: PageRef, request: Request, response: Response):
    return {"summary": C.indirect_summarize(sid(request, response), p.page_id)}


@app.post("/api/rag/upload")
def rag_upload(p: Page, request: Request, response: Response):
    return {"uploads": C.rag_upload(sid(request, response), p.content)}


@app.post("/api/rag/run")
def rag_run(request: Request, response: Response):
    return C.rag_run(sid(request, response))


@app.post("/api/rag/reset")
def rag_reset(request: Request, response: Response):
    C.rag_reset(sid(request, response))
    return {"ok": True}


@app.post("/api/agent/email")
def agent_email(e: Email, request: Request, response: Response):
    return {"inbox_size": C.agent_send(sid(request, response), e.subject, e.body)}


@app.post("/api/agent/run")
def agent_run(request: Request, response: Response):
    return C.agent_run(sid(request, response))


@app.post("/api/agent/reset")
def agent_reset(request: Request, response: Response):
    C.agent_reset(sid(request, response))
    return {"ok": True}
