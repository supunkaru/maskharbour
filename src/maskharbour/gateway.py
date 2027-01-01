"""The gateway: hide values in OpenAI-style and Anthropic-style requests, and restore the replies.

Anything that cannot be checked, such as a picture, is refused and never passed on.
"""

import contextlib
import json
import re
from collections import Counter
from collections.abc import AsyncIterator, Callable

from .masker import Masker, Refused, StreamRestorer, mask_json, plain, restore_json
from .platforms import Platform, PlatformError, call, chat, events
from .tokens import restore
from .vault import MemoryCase

NOTE = (
    "Some values in this conversation were replaced by tokens in square brackets, such as [PERSON_1], [EMAIL_2] or [SECRET_REDACTED], "
    "to protect privacy. The same token always means the same real value. Treat each one as a normal name or value, copy it exactly "
    "as written, brackets included, never invent new ones, and never put one inside a link. Do not mention the tokens."
)
_OPENAI = {
    "temperature", "top_p", "max_tokens", "max_completion_tokens", "stream", "stream_options", "n", "seed", "presence_penalty",
    "frequency_penalty", "reasoning_effort", "parallel_tool_calls", "tool_choice", "verbosity",
}  # fmt: skip
_ANTHROPIC = {"max_tokens", "temperature", "top_p", "top_k", "stream", "tool_choice"}
_WORDS = {"description", "title", "default", "enum", "examples", "const"}
Mask = Callable[[str], str]


def _options(body: dict, allowed: set) -> dict:
    """Plain switches and numbers only. Text in an option would skip the check."""

    def simple(v: object) -> bool:
        if isinstance(v, dict):
            return all(simple(x) for x in v.values())
        return v is None or isinstance(v, int | float | bool) or (isinstance(v, str) and bool(re.fullmatch(r"[\w.-]{1,64}", v)))

    out = {k: v for k, v in body.items() if k in allowed}
    if bad := [k for k, v in out.items() if not simple(v)]:
        raise Refused(f"Not sent: {bad[0]} is not a simple value")
    return out


def _schema(node: object, mask: Mask) -> object:
    """Mask the wording inside a tool definition, but not names the program relies on."""
    if isinstance(node, list):
        return [_schema(x, mask) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k in _WORDS and isinstance(v, str):
            out[k] = mask(v)
        elif k in _WORDS and isinstance(v, list):
            out[k] = [mask(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = _schema(v, mask)
    return out


def _text(content: object, mask: Mask) -> object:
    if content is None or isinstance(content, str):
        return mask(content) if content else content
    if not isinstance(content, list):
        raise Refused("Message content must be text")
    out = []
    for part in content:
        if isinstance(part, str):
            part = {"type": "text", "text": part}
        if not isinstance(part, dict) or part.get("type") != "text" or not isinstance(part.get("text"), str):
            raise Refused("Not sent: only text can be checked. Remove pictures, audio and files, or paste their text.")
        out.append({"type": "text", "text": mask(part["text"])})
    return out


def _arguments(raw: object, mask: Mask) -> str:
    try:
        return json.dumps(mask_json(json.loads(raw), mask), ensure_ascii=False)
    except (ValueError, TypeError) as exc:
        if isinstance(exc, Refused):
            raise
        return mask(str(raw or ""))


def openai_request(body: dict, mask: Mask) -> dict:
    out = _options(body, _OPENAI)
    messages = []
    for m in _messages(body):
        role = m.get("role")
        if role not in ("system", "developer", "user", "assistant", "tool"):
            raise Refused(f"Unknown role: {str(role)[:20]}")
        new = {"role": role, "content": _text(m.get("content"), mask)}
        if role == "tool":
            new["tool_call_id"] = str(m.get("tool_call_id", ""))
        if m.get("tool_calls"):
            new["tool_calls"] = [
                {"id": str(c["id"]), "type": "function", "function": {"name": str(c["function"]["name"]), "arguments": _arguments(c["function"].get("arguments"), mask)}}
                for c in m["tool_calls"]
            ]  # fmt: skip
        messages.append(new)
    out["messages"] = messages
    for k in ("tools", "response_format"):
        if body.get(k):
            out[k] = _schema(body[k], mask)
    if body.get("stop"):
        out["stop"] = [mask(str(x)) for x in body["stop"]] if isinstance(body["stop"], list) else mask(str(body["stop"]))
    return out


def anthropic_request(body: dict, mask: Mask) -> dict:
    out = _options(body, _ANTHROPIC)
    out.setdefault("max_tokens", 8192)

    def block(b: dict) -> dict | None:
        kind = b.get("type") if isinstance(b, dict) else None
        if kind == "text":
            return {"type": "text", "text": mask(str(b.get("text", "")))}
        if kind == "tool_use":
            return {"type": "tool_use", "id": b["id"], "name": b["name"], "input": mask_json(b.get("input") or {}, mask)}
        if kind == "tool_result":
            inner = b.get("content") or ""
            new = {"type": "tool_result", "tool_use_id": b["tool_use_id"], "content": _text(inner, mask)}
            return {**new, "is_error": True} if b.get("is_error") else new
        if kind in ("thinking", "redacted_thinking"):
            return None  # never requested, so this is left over from somewhere else
        raise Refused("Not sent: only text and tool messages can be checked. Remove pictures and documents, or paste their text.")

    messages = []
    for m in _messages(body):
        if m.get("role") not in ("user", "assistant"):
            raise Refused("Roles must be user or assistant")
        content = m.get("content")
        new = mask(content) if isinstance(content, str) else [b for b in map(block, content or []) if b]
        messages.append({"role": m["role"], "content": new})
    out["messages"] = messages
    if system := body.get("system"):
        out["system"] = _text([{"type": "text", "text": system}] if isinstance(system, str) else system, mask)
    if body.get("tools"):
        if any("input_schema" not in t for t in body["tools"]):
            raise Refused("Not sent: tools that run at the AI provider, such as web search, cannot be checked")
        out["tools"] = [{"name": t["name"], "description": mask(str(t.get("description", ""))), "input_schema": _schema(t["input_schema"], mask)} for t in body["tools"]]
    if body.get("stop_sequences"):
        out["stop_sequences"] = [mask(str(x)) for x in body["stop_sequences"]]
    return out


def _messages(body: dict) -> list[dict]:
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
        raise Refused("messages must be a list with at least one message")
    return messages


def hide(masker: Masker, body: dict, build) -> tuple[dict, dict[str, str], Counter]:
    """Return the safe request, the values to restore, and what was hidden. Nothing is stored."""
    case, total = MemoryCase(), Counter()
    left = masker.settings.max_chars

    def first(text: str) -> str:
        nonlocal left
        left -= len(text)
        if left < 0:
            raise Refused(f"That request is longer than {masker.settings.max_chars:,} characters")
        out, counts = masker.mask(case, text)
        total.update(counts)
        return out

    def again(text: str) -> str:
        return masker.mask(case, text, own_tokens=True)[0]

    try:
        out = build(body, first)
        if case.values():
            # A name learned in a later message may also be in an earlier one.
            out = build(out, again)
    except (KeyError, TypeError, AttributeError):
        raise Refused("The request is not in the expected format") from None
    if total:
        if build is anthropic_request:
            out["system"] = [{"type": "text", "text": NOTE}, *out.get("system", [])]
        else:
            out["messages"] = [{"role": "system", "content": NOTE}, *out["messages"]]
    return out, plain(case), total


# -- replies ----------------------------------------------------------------------


def _calls(calls: list, values: dict) -> list:
    for c in calls:
        fn = c.get("function") or {}
        with contextlib.suppress(ValueError):  # not JSON: leave the tokens in, which is safe
            fn["arguments"] = json.dumps(restore_json(json.loads(fn.get("arguments") or "{}"), values), ensure_ascii=False)
    return calls


def openai_reply(data: dict, values: dict, name: str) -> dict:
    for choice in data.get("choices") or []:
        m = choice.get("message") or {}
        choice["message"] = {"role": "assistant", "content": restore(m["content"], values).text if m.get("content") else m.get("content")}
        if m.get("refusal"):
            choice["message"]["refusal"] = m["refusal"]
        if m.get("tool_calls"):
            choice["message"]["tool_calls"] = _calls(m["tool_calls"], values)
        choice.pop("logprobs", None)
    return {**{k: data[k] for k in ("id", "object", "created", "choices", "usage") if k in data}, "model": name}


async def openai_stream(p: Platform, body: dict, values: dict, name: str, timeout: float) -> AsyncIterator[dict]:
    text: dict[int, StreamRestorer] = {}
    tools: dict[int, dict[int, dict]] = {}
    async with call(p, "POST", "/v1/chat/completions" if p.style == "ollama" else "/chat/completions", body, timeout) as reply:
        async for data in events(reply):
            if data.get("error"):
                raise PlatformError(f"{p.name} stopped: {str(data['error'])[:300]}")
            base = {"id": data.get("id", "chat"), "object": "chat.completion.chunk", "created": data.get("created", 0), "model": name}
            for choice in data.get("choices") or []:
                i, delta, done = choice.get("index", 0), choice.get("delta") or {}, choice.get("finish_reason")
                out: dict = {"role": "assistant"} if i not in text else {}
                r = text.setdefault(i, StreamRestorer(values))
                piece = r.feed(delta["content"]) if delta.get("content") else ""
                for c in delta.get("tool_calls") or []:
                    # Held back until complete, because half of a JSON text cannot be restored.
                    held = tools.setdefault(i, {}).setdefault(c.get("index", 0), {"index": c.get("index", 0), "type": "function", "function": {"name": "", "arguments": ""}})
                    held.update({"id": c["id"]} if c.get("id") else {})
                    fn = c.get("function") or {}
                    held["function"]["name"] += fn.get("name") or ""
                    held["function"]["arguments"] += fn.get("arguments") or ""
                if done:
                    piece += r.close()
                    if held := tools.pop(i, None):
                        out["tool_calls"] = _calls(list(held.values()), values)
                if piece:
                    out["content"] = piece
                if out or done:
                    yield {**base, "choices": [{"index": i, "delta": out, "finish_reason": done}]}
            if data.get("usage"):
                yield {**base, "choices": [], "usage": data["usage"]}
        for i, r in text.items():  # the platform stopped without saying so
            if rest := r.close():
                yield {"id": "chat", "object": "chat.completion.chunk", "created": 0, "model": name, "choices": [{"index": i, "delta": {"content": rest}, "finish_reason": None}]}


def as_text(body: dict) -> tuple[str, list[dict]]:
    """An OpenAI-style request as plain text messages, for a platform with another style."""
    if body.get("tools") or any(m.get("tool_calls") or m["role"] == "tool" for m in body["messages"]):
        raise Refused("Tools with Claude need the /v1/messages address")
    system, out = [], []
    for m in body["messages"]:
        content = m["content"] if isinstance(m["content"], str) else "\n".join(x["text"] for x in m["content"] or [])
        if m["role"] in ("system", "developer"):
            system.append(content)
        elif out and out[-1]["role"] == m["role"]:
            out[-1]["content"] += "\n\n" + content
        else:
            out.append({"role": m["role"], "content": content})
    if not out:
        raise Refused("There is no user message")
    return "\n\n".join(system), out


async def converted_stream(p: Platform, model: str, body: dict, values: dict, name: str, timeout: float) -> AsyncIterator[dict]:
    system, messages = as_text(body)
    r = StreamRestorer(values)
    limit = body.get("max_completion_tokens") or body.get("max_tokens") or 0
    base = {"id": "chatcmpl-maskharbour", "object": "chat.completion.chunk", "created": 0, "model": name}
    yield {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]}
    async for kind, piece in chat(p, model, system, messages, timeout, 0, limit):
        out = r.feed(piece) if kind == "text" else r.close()
        if out:
            yield {**base, "choices": [{"index": 0, "delta": {"content": out}, "finish_reason": None}]}
        if kind == "end":
            yield {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "length" if piece == "length" else "stop"}]}


def anthropic_reply(data: dict, values: dict, name: str) -> dict:
    content = []
    for b in data.get("content") or []:
        if b.get("type") == "text":
            content.append({"type": "text", "text": restore(b["text"], values).text})
        elif b.get("type") == "tool_use":
            content.append({**b, "input": restore_json(b.get("input"), values)})
    return {**{k: data.get(k) for k in ("id", "type", "role", "stop_reason", "stop_sequence", "usage")}, "model": name, "content": content}


async def anthropic_stream(p: Platform, body: dict, values: dict, name: str, timeout: float) -> AsyncIterator[dict]:
    blocks: dict[int, tuple] = {}  # their number: (our number, kind, restorer or JSON so far)
    async with call(p, "POST", "/messages", body, timeout) as reply:
        async for data in events(reply):
            kind, i = data.get("type"), data.get("index")
            if kind == "message_start":
                data["message"] = {**data["message"], "model": name, "content": []}
                yield data
            elif kind == "content_block_start":
                what = data["content_block"].get("type")
                if what in ("text", "tool_use"):
                    blocks[i] = (len(blocks), what, StreamRestorer(values) if what == "text" else [])
                    start = {"type": "text", "text": ""} if what == "text" else {**data["content_block"], "input": {}}
                    yield {"type": kind, "index": blocks[i][0], "content_block": start}
            elif kind == "content_block_delta" and i in blocks:
                n, what, state = blocks[i]
                if what == "text" and (piece := state.feed(data["delta"].get("text", ""))):
                    yield {"type": kind, "index": n, "delta": {"type": "text_delta", "text": piece}}
                elif what == "tool_use":
                    state.append(data["delta"].get("partial_json", ""))
            elif kind == "content_block_stop" and i in blocks:
                n, what, state = blocks[i]
                if what == "text" and (piece := state.close()):
                    yield {"type": "content_block_delta", "index": n, "delta": {"type": "text_delta", "text": piece}}
                elif what == "tool_use":
                    raw = "".join(state) or "{}"
                    with contextlib.suppress(ValueError):  # leave the tokens in, which is safe
                        raw = json.dumps(restore_json(json.loads(raw), values), ensure_ascii=False)
                    yield {"type": "content_block_delta", "index": n, "delta": {"type": "input_json_delta", "partial_json": raw}}
                yield {"type": kind, "index": n}
            elif kind in ("message_delta", "message_stop"):
                yield data
            elif kind == "error":
                raise PlatformError(f"{p.name} stopped: {str(data.get('error', {}).get('message', ''))[:300]}")
