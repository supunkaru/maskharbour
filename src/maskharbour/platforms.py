"""Connections to AI platforms. Everything passed in here must already be masked."""

import ipaddress
import json
import re
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

# kind: name, address, API style, needs a key, note
KINDS = {
    "openai": ("ChatGPT (OpenAI)", "https://api.openai.com/v1", "openai", True, "Get a key at platform.openai.com. A ChatGPT subscription does not include one."),
    "claude": ("Claude (Anthropic)", "https://api.anthropic.com/v1", "anthropic", True, "Get a key at platform.claude.com. A Claude subscription does not include one."),
    "gemini": ("Gemini (Google)", "https://generativelanguage.googleapis.com/v1beta/openai", "openai", True, "Get a key at aistudio.google.com."),
    "deepseek": ("DeepSeek", "https://api.deepseek.com", "openai", True, "Get a key at platform.deepseek.com."),
    "ollama": ("Ollama (on your own computer)", "http://127.0.0.1:11434", "ollama", False, "Runs models on your own machine, so nothing leaves it."),
    "other": ("Another service", "", "openai", False, "Any service with an OpenAI-style API, such as vLLM, LM Studio, OpenRouter or Mistral."),
}  # fmt: skip
WARNINGS = {
    "deepseek": "DeepSeek runs this service from China, under Chinese law. Some governments, Australia's included, do not allow it on their devices. Masking lowers the risk but can miss things. To keep DeepSeek models on your own machine, use Ollama.",
}
NOT_CHAT = re.compile(r"embed|tts|whisper|dall-e|image|audio|moderation|realtime|transcribe|imagen|veo|aqa|rerank|guard|sora|davinci|babbage", re.I)
# Google still lists these, but refuses them for new accounts, or they are not for text chat.
NOT_GEMINI = re.compile(r"gemini-[12][.-]|robotics|computer-use|live|deep-research|lyria|banana|omni", re.I)
transport: httpx.AsyncBaseTransport | None = None  # replaced in tests


class PlatformError(RuntimeError):
    """The message is safe to show."""

    def __init__(self, text: str, status: int = 502):
        super().__init__(text)
        self.status = status


@dataclass
class Platform:
    kind: str
    slug: str
    name: str
    url: str
    key: str = ""

    @property
    def style(self) -> str:
        return KINDS[self.kind][2]


def is_local(url: str) -> bool:
    """True only if every address behind the URL is on this machine or a private network."""
    try:
        found = {i[4][0] for i in socket.getaddrinfo(urlsplit(url).hostname or "", None)}
    except (OSError, UnicodeError):
        return False
    return bool(found) and all((ip := ipaddress.ip_address(a.split("%")[0])).is_loopback or ip.is_private for a in found)


def check_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise PlatformError("Use an address such as https://ai.example.com/v1", 400)
    if parts.scheme == "http" and not is_local(url):
        raise PlatformError("Use https. Plain http is allowed only on your own network", 400)
    return url.strip().rstrip("/")


def _headers(p: Platform) -> dict:
    if p.style == "anthropic":
        return {"x-api-key": p.key, "anthropic-version": "2023-06-01"}
    return {"Authorization": f"Bearer {p.key}"} if p.key else {}


@asynccontextmanager
async def call(p: Platform, method: str, path: str, body: dict | None, timeout: float, base: str = "") -> AsyncIterator[httpx.Response]:
    """Open a request and yield the reply once its status is good."""
    limits = httpx.Timeout(timeout, connect=15)
    async with httpx.AsyncClient(transport=transport, timeout=limits, follow_redirects=False, trust_env=not is_local(p.url)) as client:
        try:
            async with client.stream(method, (base or p.url) + path, json=body, headers=_headers(p)) as reply:
                if reply.status_code != 200:
                    await reply.aread()
                    raise _problem(p, reply)
                yield reply
        except httpx.TimeoutException:
            raise PlatformError(f"{p.name} did not answer in time", 504) from None
        except httpx.HTTPError as exc:
            hint = " Is Ollama running?" if p.kind == "ollama" else ""
            raise PlatformError(f"Could not reach {p.name} ({type(exc).__name__}).{hint}") from None


def _problem(p: Platform, reply: httpx.Response) -> PlatformError:
    try:
        data = reply.json()
        data = data[0] if isinstance(data, list) else data
        error = data.get("error", "")
        said = str(error.get("message", "") if isinstance(error, dict) else error)
    except (ValueError, AttributeError, IndexError):
        said = ""
    code = reply.status_code
    text = {
        401: f"{p.name} refused the API key.", 403: f"{p.name} refused the API key.", 402: f"Your {p.name} account needs credit.",
        404: f"{p.name} does not offer that model to your account. Choose another model.", 429: f"{p.name} says you have reached its limit, or need to add credit.",
    }.get(code, f"{p.name} answered with error {code}.")  # fmt: skip
    if p.kind == "gemini" and code == 429 and re.search(r"limit: 0\b", said):
        return PlatformError("Gemini does not offer that model on the free tier. Choose a Flash model.", 429)
    said = said[:300]
    # A rejected key can be repeated in the message, so leave the message out.
    return PlatformError(text + (f" It said: {said}" if said and code not in (401, 403) else ""), 429 if code == 429 else 400 if code in (400, 404, 413, 422) else 502)


async def models(p: Platform) -> list[str]:
    path = "/api/tags" if p.style == "ollama" else "/models?limit=1000" if p.style == "anthropic" else "/models"
    async with call(p, "GET", path, None, 30) as reply:
        try:
            data = json.loads(await reply.aread())
            rows = [m["name"] for m in data["models"]] if p.style == "ollama" else [m["id"] for m in data["data"]]
        except (ValueError, KeyError, TypeError):
            raise PlatformError(f"{p.name} sent a model list that could not be read") from None
    names = {str(r).removeprefix("models/") for r in rows}
    return usable(p.kind, sorted(n for n in names if not NOT_CHAT.search(n)))


def usable(kind: str, names: list[str]) -> list[str]:
    """The chat models worth offering, with the best first choice at the top."""
    if kind != "gemini":
        return names

    def order(n: str) -> tuple:
        version = re.search(r"gemini-(\d+(?:\.\d+)?)", n)
        # Flash models are the ones with a free tier.
        return "flash" not in n or not version, "preview" in n or "exp" in n, -float(version[1]) if version else 0, n

    return sorted((n for n in names if not NOT_GEMINI.search(n)), key=order)


async def events(reply: httpx.Response) -> AsyncIterator[dict]:
    """Server-sent events, as JSON."""
    async for line in reply.aiter_lines():
        if line.startswith("data:") and (raw := line[5:].strip()) != "[DONE]":
            try:
                yield json.loads(raw)
            except ValueError:
                continue


async def chat(p: Platform, model: str, system: str, messages: list[dict], timeout: float, context: int, max_tokens: int = 0) -> AsyncIterator[tuple[str, str]]:
    """Stream an answer as ("text", piece), then ("end", reason)."""
    reason = ""
    if p.style == "ollama":
        # Ollama silently drops what does not fit, so leave out the oldest messages on purpose instead.
        room = (context - min(1500, context // 3)) * 3 - len(system)
        while len(messages) > 1 and sum(len(m["content"]) for m in messages) > room:
            messages = messages[1:]
        if len(messages[-1]["content"]) > room:
            raise PlatformError("That message is too long for the local model. Shorten it, or raise the Ollama context in Settings.", 400)
        body = {"model": model, "stream": True, "keep_alive": "30m", "messages": [{"role": "system", "content": system}, *messages],
                "options": {"num_ctx": context, **({"num_predict": max_tokens} if max_tokens else {})}}  # fmt: skip
        async with call(p, "POST", "/api/chat", body, timeout) as reply:
            async for line in reply.aiter_lines():
                if not line.strip():
                    continue
                data = json.loads(line)
                if data.get("error"):
                    raise PlatformError(f"Ollama said: {str(data['error'])[:300]}")
                if piece := data.get("message", {}).get("content"):
                    yield "text", piece
                reason = data.get("done_reason") or reason
    elif p.style == "anthropic":
        body = {"model": model, "stream": True, "max_tokens": max_tokens or 8192, "system": system, "messages": messages}
        async with call(p, "POST", "/messages", body, timeout) as reply:
            async for data in events(reply):
                kind = data.get("type")
                if kind == "error":
                    raise PlatformError(f"{p.name} stopped: {str(data.get('error', {}).get('message', ''))[:300]}")
                if kind == "content_block_delta" and data["delta"].get("type") == "text_delta":
                    yield "text", data["delta"]["text"]
                elif kind == "message_delta":
                    reason = data.get("delta", {}).get("stop_reason") or reason
    else:
        if p.kind == "gemini" and model.startswith("gemma"):  # some Gemma models refuse system messages
            messages = [{**messages[0], "content": f"{system}\n\n{messages[0]['content']}"}, *messages[1:]]
        else:
            messages = [{"role": "system", "content": system}, *messages]
        body = {"model": model, "stream": True, "messages": messages}
        if max_tokens:
            body["max_completion_tokens" if p.kind == "openai" else "max_tokens"] = max_tokens
        async with call(p, "POST", "/chat/completions", body, timeout) as reply:
            async for data in events(reply):
                if data.get("error"):
                    raise PlatformError(f"{p.name} stopped: {str(data['error'])[:300]}")
                for choice in data.get("choices") or []:
                    if piece := (choice.get("delta") or {}).get("content"):
                        yield "text", piece
                    reason = choice.get("finish_reason") or reason
    yield "end", "length" if reason in ("length", "max_tokens") else reason or "stop"
