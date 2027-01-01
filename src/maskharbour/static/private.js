// Private AI: chat, gateway and platforms.
import { $, api, ask, busy, check, dialog, el, err, field, HttpError, marked, panel, secretBox, table, toast, top, when } from "./ui.js";
import { refreshMeta } from "./app.js";

const store = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private mode */ } } };
const copy = async (text) => { try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("Select the text and copy it"); } };
export const pages = {};

// -- private chat -------------------------------------------------------------

function inline(text) {
  return text.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/).map((t) => t.startsWith("`") && t.length > 2 ? el("code", {}, t.slice(1, -1)) : t.startsWith("**") && t.length > 4 ? el("strong", {}, t.slice(2, -2)) : t);
}
// A small part of Markdown, built from text nodes. Links stay plain text, so an answer cannot hide where one goes.
function rich(text) {
  const out = [];
  let list = null, para = [];
  const flush = () => { if (para.length) out.push(el("p", {}, inline(para.join("\n")))); para = []; list = null; };
  const rows = text.split("\n");
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    let m;
    if (/^\s*```/.test(row)) {
      flush();
      const code = [];
      while (++i < rows.length && !/^\s*```/.test(rows[i])) code.push(rows[i]);
      out.push(el("pre", { tabIndex: 0 }, el("code", {}, code.join("\n"))));
    } else if ((m = row.match(/^#{1,6} (.+)/))) { flush(); out.push(el("h3", {}, inline(m[1]))); }
    else if ((m = row.match(/^\s*(?:([-*])|(\d+)[.)]) (.+)/))) {
      const tag = m[1] ? "ul" : "ol";
      if (para.length || !list || list.localName !== tag) { flush(); list = el(tag, m[2] ? { start: Number(m[2]) } : {}); out.push(list); }
      list.append(el("li", {}, inline(m[3])));
    } else if (!row.trim()) { if (!list) flush(); }
    else { if (list) flush(); para.push(row); }
  }
  flush();
  return out;
}

pages.chat = async ({ state, args, go, onLeave }) => {
  const id = args[0] || null, meta = state.meta;
  const [all, open] = await Promise.all([api("/api/chats"), id ? api(`/api/chats/${id}`) : { messages: [], model: "" }]);
  const known = meta.platforms.flatMap((p) => p.models.map((m) => `${p.slug}/${m}`));
  if (!known.length) {
    return el("div.start", {}, el("h1", {}, "Connect an AI platform first"), el("p.soft", {}, state.me.role === "admin" ? "Add ChatGPT, Claude, Gemini, DeepSeek or a model on your own computer." : "Ask your admin to add one."),
      state.me.role === "admin" && el("a.btn.primary", { href: "#/platforms" }, "Add a platform"));
  }
  let chatId = id, hide = [], show = [], values = {}, stop = null, timer, ticket = 0;
  const log = el("div.log", { "aria-live": "polite" }), text = el("textarea", { placeholder: "Write a message. Names and private details are hidden before it is sent.", "aria-label": "Message" }), e = err();
  const model = el("select", { "aria-label": "AI model", onchange: () => store.set("model", model.value) }, meta.platforms.map((p) => el("optgroup", { label: p.name + (p.local ? "" : ", online") }, p.models.map((m) => el("option", { value: `${p.slug}/${m}` }, `${p.slug} / ${m}`)))));
  model.value = [open.model, store.get("model")].find((m) => known.includes(m)) || known[0];
  const count = el("span.soft", {}, ""), seen = el("pre", { tabIndex: 0, "aria-label": "What the AI will see" }), hideButton = el("button", { onclick: () => {
    const s = getSelection(), t = String(s).trim();
    if (!t || !seen.contains(s.anchorNode)) return toast("Select some words in the box first");
    if (show.some((x) => x.toLowerCase() === t.toLowerCase())) show = show.filter((x) => x.toLowerCase() !== t.toLowerCase()); // back to its own kind of token
    else hide.push(t);
    look();
  } }, "Hide the selected words");
  const side = el("aside.sees", { "aria-label": "Privacy check" }, el("div.row.between", {}, el("h2", {}, "What the AI will see"), el("button.shut", { onclick: () => side.classList.remove("open") }, "Close")), seen, hideButton, el("p.hint", {}, "Click a highlighted token to show the AI the real value. Passwords always stay hidden."));
  const idle = () => { seen.replaceChildren(el("span.soft", {}, "Start typing to see it here.")); count.textContent = ""; values = {}; };

  async function look(keepError = false) {
    clearTimeout(timer);
    const mine = ++ticket;
    if (!text.value.trim()) return idle();
    try {
      const r = await api("/api/chats/preview", { text: text.value, chat_id: chatId, hide, show });
      if (mine !== ticket) return;
      values = r.values;
      seen.replaceChildren(...marked(r.masked, (t) => { if (values[t]) { show.push(values[t]); hide = hide.filter((x) => x.toLowerCase() !== values[t].toLowerCase()); look(); } }));
      count.textContent = r.count === 1 ? "1 value hidden" : `${r.count} values hidden`;
      if (!keepError) e.textContent = "";
    } catch (x) { if (mine === ticket) { e.textContent = x.message; count.textContent = ""; } }
  }
  text.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => look(), 350); });
  text.addEventListener("keydown", (x) => { if (x.key === "Enter" && !x.shiftKey && !x.isComposing && matchMedia("(min-width:761px)").matches) { x.preventDefault(); if (!stop) send(); } });

  function message(m) {
    let raw = false;
    const body = el("div.body"), note = el("p.hint", {}, m.note || ""), draw = () => {
      body.replaceChildren(...(raw ? [el("div.raw", {}, marked(m.masked))] : m.role === "user" ? [m.text] : rich(m.text)));
      flip.textContent = raw ? "Show the real text" : m.role === "user" ? "Show what the AI saw" : "Show what the AI wrote";
      flip.hidden = m.masked == null || m.masked === m.text;
      note.textContent = m.note || "";
    };
    const flip = el("button.link", { onclick: () => { raw = !raw; draw(); } });
    const node = el(`div.msg.${m.role}`, {}, el("header", {}, el("span", {}, m.role === "user" ? "You" : m.model), el("span.row", {}, flip, m.role !== "user" && el("button.link", { onclick: () => copy(m.text) }, "Copy"))), body, note);
    draw();
    return { node, draw };
  }
  const near = () => log.scrollHeight - log.scrollTop - log.clientHeight < 120;

  async function send() {
    const mine = text.value;
    if (!mine.trim()) return;
    const sent = { text: mine, chat_id: chatId, model: model.value, hide, show };
    const you = { role: "user", text: mine, masked: null }, reply = { role: "assistant", text: "", masked: null, model: model.value }, a = message(you), b = message(reply);
    b.node.querySelector(".body").replaceChildren(el("span.soft", {}, el("span.spin"), "Waiting for the answer"));
    if (!chatId) log.replaceChildren();
    log.append(a.node, b.node);
    log.scrollTop = log.scrollHeight;
    text.value = ""; hide = []; show = []; ticket++; idle(); e.textContent = "";
    stop = new AbortController();
    button.textContent = "Stop";
    let failed = "", isNew = !chatId;
    try {
      const res = await fetch("/api/chats/send", { method: "POST", headers: { "Content-Type": "application/json", "X-MaskHarbour": "1" }, body: JSON.stringify(sent), signal: stop.signal });
      if (!res.ok) throw new HttpError(res.status, (await res.json().catch(() => ({}))).detail || `Error ${res.status}`);
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let rest = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        rest += value;
        const rows = rest.split("\n");
        rest = rows.pop();
        const follow = near();
        for (const r of rows.filter(Boolean).map((x) => JSON.parse(x))) {
          if (r.type === "start") { chatId = r.chat_id; you.masked = r.masked; a.draw(); }
          else if (r.type === "text") reply.text += r.text;
          else if (r.type === "done") { reply.masked = r.masked; reply.note = r.note; }
          else if (r.type === "error") failed = r.detail;
        }
        if (reply.text) b.draw();
        if (follow) log.scrollTop = log.scrollHeight;
      }
    } catch (x) {
      if (x.name !== "AbortError") failed = x.message || "The connection was lost";
      else if (reply.text) { reply.note = "Stopped early."; b.draw(); } else failed = " ";
    }
    stop = null;
    button.textContent = "Send";
    if (failed) { // nothing was kept, so give the message back
      a.node.remove(); b.node.remove();
      if (isNew) { chatId = null; welcome(); }
      text.value = mine; hide = sent.hide; show = sent.show; look(true);
      e.textContent = failed;
    } else if (isNew) go(`#/chat/${chatId}`);
    text.focus();
  }
  const button = el("button.primary", { onclick: () => (stop ? stop.abort() : send()) }, "Send");
  const file = el("input", { type: "file", accept: ".txt,.md,.csv,.json,.log,.xml,.yaml,.yml,.py,.js,.ts,.sql,.html,.eml,.conf,.ini", "aria-label": "Add a text file", onchange: async () => {
    const f = file.files[0];
    file.value = "";
    if (!f) return;
    if (f.size > meta.max_chars) return toast("That file is too long");
    const t = await f.text();
    if (t.includes("\0")) return toast("Only text files can be checked");
    text.value += `${text.value && "\n\n"}File ${f.name}:\n${t}`;
    look();
  } });
  const welcome = () => log.replaceChildren(el("div.start", {}, el("h1", {}, "Write as you normally would"), el("p.soft", {}, "Names, phone numbers, addresses, passwords and other private details become tokens before the AI sees them. The answer comes back with the real values in place."), el("p.soft", {}, "It can miss things, so check the highlighted tokens before you send something sensitive.")));
  if (open.messages.length) log.append(...open.messages.map((m) => message(m).node)); else welcome();
  idle();
  onLeave(() => { stop?.abort(); clearTimeout(timer); });
  setTimeout(() => { log.scrollTop = log.scrollHeight; if (matchMedia("(min-width:761px)").matches) text.focus(); });
  return el("div.chat", {}, el("nav.chats", { "aria-label": "Your chats" }, el("button", { onclick: () => go(id ? "#/chat" : `#/chat/`) }, "New chat"), all.length ? all.map((c) => el("a", { href: `#/chat/${c.id}`, title: c.title, "aria-current": c.id === id ? "page" : null }, c.title)) : el("p.empty.small", {}, `Your chats appear here and are deleted after ${meta.days} days.`)),
    el("section.talk", {}, log, el("div.compose", {}, e, text, el("div.row.between", {}, el("div.row", {}, model, el("label.btn.files", {}, "Add a text file", file), el("button.peek", { onclick: () => side.classList.add("open") }, "Privacy check"), count), el("div.row", {}, id && el("button.danger", { onclick: async () => { if (await ask("Delete this chat?", "The messages and the hidden values are erased. This cannot be undone.", "Delete chat")) { await api(`/api/chats/${id}`, undefined, "DELETE"); go("#/chat"); } } }, "Delete"), button)))), side);
};

// -- gateway ------------------------------------------------------------------

pages.gateway = async ({ state, reload }) => {
  const tokens = await api("/api/tokens").then((l) => l.filter((t) => t.scope === "gateway")), base = location.origin, names = state.meta.platforms.flatMap((p) => p.models.map((m) => [`${p.slug}/${m}`, p]));
  const claude = names.find(([, p]) => p.kind === "claude"), first = (names[0] || ["claude/model-name"])[0];
  const tn = el("input", { type: "text", maxLength: 80, placeholder: "Such as: my notes script", "aria-label": "Token name" });
  const add = el("button.primary", { onclick: () => busy(add, "Creating…", async () => { if (!tn.value.trim()) return toast("Give the token a name"); const r = await api("/api/tokens", { name: tn.value, scope: "gateway" }); await reload(); secretBox("Your gateway token", "Use it in place of the platform's API key.", r.token); }) }, "Create token");
  const sample = (title, code) => el("div", {}, el("div.row.between", {}, el("h3", {}, title), el("button.link", { onclick: () => copy(code) }, "Copy")), el("pre.auto", { tabIndex: 0 }, code));
  return el("div.stack", {}, top("Gateway", "Point your other apps and scripts here instead of at the AI platform. Private values are hidden on the way out and restored on the way back. The gateway stores no messages."),
    panel("1. Create a token", table(["Name", "Created", "Last used", ""], tokens.map((t) => el("tr", {}, el("td", {}, t.name), el("td.soft", {}, when(t.created)), el("td.soft", {}, when(t.last_used)), el("td", {}, el("button.danger", { onclick: async () => { await api(`/api/tokens/${t.id}`, undefined, "DELETE"); reload(); } }, "Delete")))), "No tokens yet."), el("div.row", {}, el("div", {}, tn), add)),
    panel("2. Change the address in your app", table(["Your app uses", "Base address"], [el("tr", {}, el("td", {}, "The OpenAI format (most apps)"), el("td.mono", {}, `${base}/v1`)), el("tr", {}, el("td", {}, "The Anthropic format"), el("td.mono", {}, base))]),
      sample("Python, OpenAI library", `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/v1", api_key="YOUR_TOKEN")\nreply = client.chat.completions.create(\n    model="${first}",\n    messages=[{"role": "user", "content": "Write a kind note to Sarah Nguyen"}],\n)\nprint(reply.choices[0].message.content)`),
      sample("Command line", `curl ${base}/v1/chat/completions \\\n  -H "Authorization: Bearer YOUR_TOKEN" -H "Content-Type: application/json" \\\n  -d '{"model": "${first}", "messages": [{"role": "user", "content": "Write a kind note to Sarah Nguyen"}]}'`),
      claude && sample("Python, Anthropic library", `from anthropic import Anthropic\n\nclient = Anthropic(base_url="${base}", api_key="YOUR_TOKEN")\nreply = client.messages.create(\n    model="${claude[0]}", max_tokens=1000,\n    messages=[{"role": "user", "content": "Write a kind note to Sarah Nguyen"}],\n)\nprint(reply.content[0].text)`)),
    panel("Good to know", el("ul.plain", {}, ["Pictures, audio and files are refused, because they cannot be checked.", "Tool calls work. Their arguments are hidden and restored too.", "With a home-made HTTPS certificate, your app must be told to trust it."].map((t) => el("li", {}, t)))),
    names.length > 0 && panel("Model names you can use", el("pre.auto", { tabIndex: 0 }, names.map((n) => n[0]).join("\n"))));
};

// -- platforms ----------------------------------------------------------------

pages.platforms = async ({ state, reload }) => {
  const list = await api("/api/platforms"), kinds = state.meta.kinds, have = new Set(list.map((p) => p.kind));
  const again = async (text) => { await refreshMeta(); reload(); toast(text); };
  function edit(k, p) {
    const spec = kinds[k], key = el("input", { type: "password", autocomplete: "off", placeholder: p?.has_key ? "Saved. Leave empty to keep it" : "" }), url = el("input", { type: "url", value: p?.url || spec.url }), name = el("input", { type: "text", value: p?.name || "", maxLength: 40 }), e = err();
    const ok = spec.warning && !p ? check("I understand, connect it anyway", false) : null;
    const b = el("button.primary", { onclick: () => busy(b, "Connecting…", async () => {
      const r = await api(p ? `/api/platforms/${p.id}` : "/api/platforms", { kind: k, key: key.value, url: url.value, name: name.value, accept: ok ? $("input", ok).checked : false }, p ? "PUT" : "POST");
      d.close(); again(`Connected. ${r.models === 1 ? "1 model" : `${r.models} models`} found.`);
    }, e) }, p ? "Save and check" : "Connect");
    const d = dialog(p ? p.name : spec.name, spec.warning && el("p.note.bad", {}, spec.warning), el("p.soft", {}, spec.note), k === "other" && field("Name", name), ["ollama", "other"].includes(k) && field("Address", url), k !== "ollama" && field(spec.needs_key ? "API key" : "API key, if it needs one", key, "Stored encrypted on this server. It is never shown again."), ok, el("div.row", {}, b, el("button", { onclick: () => d.close() }, "Close")), e);
  }
  return el("div.stack", {}, top("AI platforms", "People on this server can use every platform you turn on here. Online platforms charge your account."),
    panel("Connected", table(["Platform", "Where it runs", "Models", ""], list.map((p) => el("tr", {}, el("td", {}, el("strong", {}, p.name), !p.enabled && el("div.small.bad", {}, "Turned off")), el("td", {}, p.local ? el("span.good", {}, "On your network") : "Online", el("div.small.soft", {}, p.url)), el("td", {}, String(p.models.length)),
      el("td", {}, el("div.row", {}, el("button", { onclick: () => edit(p.kind, p) }, "Edit or refresh"), el("button", { onclick: async () => { await api(`/api/platforms/${p.id}`, { enabled: !p.enabled }, "PATCH"); again(p.enabled ? "Turned off" : "Turned on"); } }, p.enabled ? "Turn off" : "Turn on"),
        el("button.danger", { onclick: async () => { if (await ask(`Remove ${p.name}?`, "Its API key is deleted from this server.", "Remove")) { await api(`/api/platforms/${p.id}`, undefined, "DELETE"); again("Removed"); } } }, "Remove"))))), "Nothing is connected yet.")),
    panel("Add a platform", table(["Platform", "", ""], Object.entries(kinds).filter(([k]) => k === "other" || !have.has(k)).map(([k, v]) => el("tr", {}, el("td.nowrap", {}, el("strong", {}, v.name)), el("td.soft", {}, v.note), el("td", {}, el("button", { onclick: () => edit(k) }, "Connect")))), "")));
};
