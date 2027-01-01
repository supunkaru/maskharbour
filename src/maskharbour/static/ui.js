// Small helpers. All text goes in as text nodes, never as HTML, because logs are hostile input.
export const $ = (s, root = document) => root.querySelector(s);

export function el(tag, props = {}, ...kids) {
  const [name, ...classes] = tag.split(".");
  const node = document.createElement(name || "div");
  if (classes.length) node.className = classes.join(" ");
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k in node && !["list", "form"].includes(k)) node[k] = v;
    else node.setAttribute(k, v === true ? "" : v);
  }
  node.append(...kids.flat(9).filter((x) => x != null && x !== false));
  return node;
}

export const TOKEN = /\[[A-Z]+(?:_[A-Z]+)*_(?:\d+(?:_NET_[A-Z]+)?|REDACTED)\]/g;
export function marked(text, onToken) {
  const out = [];
  let pos = 0;
  for (const m of text.matchAll(TOKEN)) {
    out.push(text.slice(pos, m.index));
    const fixed = !onToken || m[0].endsWith("_REDACTED]") || m[0].startsWith("[LITERAL");
    out.push(fixed ? el("mark.tok", {}, m[0])
      : el("button.tok", { type: "button", title: "Show the AI the real value", onclick: () => onToken(m[0]) }, m[0]));
    pos = m.index + m[0].length;
  }
  out.push(text.slice(pos));
  return out;
}

export function lines(text, hits = []) {
  const set = new Set(hits);
  return text.split("\n").slice(0, 3000).map((t, i) => el(`div.line${set.has(i + 1) ? ".hit" : ""}`, {}, el("span", {}, String(i + 1)), el("span", {}, marked(t))));
}

export class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export let onSignedOut = () => {};
export const setSignedOut = (f) => (onSignedOut = f);

export async function api(path, body, method = body === undefined ? "GET" : "POST", extra = {}) {
  const raw = body instanceof Blob;
  const headers = { "X-MaskHarbour": "1", ...extra };
  if (body !== undefined && !raw) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : raw ? body : JSON.stringify(body) });
  } catch {
    throw new HttpError(0, "The server did not answer. Check that MaskHarbour is still running.");
  }
  const data = await res.json().catch(() => ({}));
  if (res.ok) return data;
  if (res.status === 401 && !path.startsWith("/api/login")) onSignedOut();
  throw new HttpError(res.status, data.detail || `Error ${res.status}`);
}
export const quiet = (path) => api(path, undefined, "GET", { "X-Background": "1" });

let timer;
export function toast(text) {
  const t = $("#toast");
  t.textContent = text;
  t.classList.add("on");
  clearTimeout(timer);
  timer = setTimeout(() => t.classList.remove("on"), 3500);
}

export async function busy(button, label, work, errorBox) {
  const before = [...button.childNodes];
  button.disabled = true;
  if (label) button.replaceChildren(label);
  if (errorBox) errorBox.textContent = "";
  try {
    return await work();
  } catch (e) {
    errorBox ? (errorBox.textContent = e.message) : toast(e.message);
  } finally {
    button.disabled = false;
    button.replaceChildren(...before);
  }
}

export function dialog(title, ...body) {
  const d = el("dialog", { onclose: () => d.remove() }, el("h2", {}, title), body);
  document.body.append(d);
  d.showModal();
  return d;
}
export function ask(title, text, action, danger = true) {
  return new Promise((done) => {
    let ok = false;
    const d = dialog(title, el("p", {}, text), el("div.row", {},
      el(`button.primary`, { onclick: () => { ok = true; d.close(); } }, action),
      el("button", { onclick: () => d.close() }, "Keep it as it is")));
    d.addEventListener("close", () => done(ok));
  });
}
export function secretBox(title, text, value) {
  const d = dialog(title, el("p", {}, text), el("pre.auto", { tabIndex: 0 }, value), el("p.hint", {}, "It is shown only once."),
    el("div.row", {}, el("button.primary", { onclick: async () => { try { await navigator.clipboard.writeText(value); toast("Copied"); } catch { toast("Select the text and copy it"); } } }, "Copy"),
      el("button", { onclick: () => d.close() }, "Close")));
}

export const field = (label, input, hint) => {
  input.id ||= "f" + Math.random().toString(36).slice(2);
  return el("div.field", {}, el("label", { htmlFor: input.id }, label), input, hint && el("p.hint", {}, hint));
};
export const check = (label, checked, props = {}) => el("label.check", {}, el("input", { type: "checkbox", checked, ...props }), el("span", {}, label));
export const choose = (options, value, props = {}) => {
  const s = el("select", props, options.map(([v, t]) => el("option", { value: v }, t)));
  s.value = value;
  return s;
};
export const when = (t) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "Never");
export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");
export const kind = (k) => ({ INT_IP: "Internal IP", PUB_IP: "Public IP", ORG: "Company", PERSON: "Name", CUSTOM: "Your own words", DOB: "Birth date", SAD: "Card security data", MAC: "MAC address", GEO: "GPS position" })[k] || (/^(TFN|ABN|ACN|SSN|SIN|IBAN|IMSI|IMEI|ICCID)$/.test(k) ? k : cap(k.toLowerCase().replaceAll("_", " ")).replace(/ id$/, " ID"));
export const sev = (s) => el(`span.sev.${s || "info"}`, {}, cap(s || "none"));
export const table = (heads, rows, empty) => rows.length
  ? el("div.scroll", {}, el("table", {}, el("thead", {}, el("tr", {}, heads.map((x) => el("th", { scope: "col" }, x)))), el("tbody", {}, rows)))
  : el("p.empty", {}, empty);

export const top = (title, text, ...actions) => el("div.top", {}, el("div", {}, el("h1", {}, title), text && el("p", {}, text)), el("div.row", {}, actions));
export const panel = (title, ...body) => el("section.panel", {}, title && el("div.row.between", {}, el("h2", {}, title)), body);
export const err = () => el("p.error", { role: "alert" });
export function save(text, name) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  el("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
export const size = (n) => (n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`);
