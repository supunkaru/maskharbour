import { icon } from "./icons.js";
import { $, api, busy, cap, el, field, quiet, setSignedOut, toast } from "./ui.js";
import { pages as core } from "./pages.js";
import { pages as ai } from "./private.js";
import { pages as manage } from "./manage.js";

const pages = { ...core, ...ai, ...manage };

const app = $("#app");
export const state = { me: null, meta: null };
let leave = null; // called when the page changes, to stop timers

const theme = (t) => {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("theme", t); } catch { /* private mode */ }
};
let saved = null;
try { saved = localStorage.getItem("theme"); } catch { /* private mode */ }
document.documentElement.dataset.theme = saved === "light" ? "light" : "dark";

const NAV = [
  ["dashboard", "Dashboard", "watch"],
  "Security logs", ["analyze", "New analysis", "analyst"], ["cases", "Cases", "analyst"], ["events", "Events", "analyst"], ["sources", "Log sources", "admin"],
  "Private AI", ["chat", "Chat", "person"], ["gateway", "Gateway", "person"], ["platforms", "AI platforms", "admin"],
  "Manage", ["alerts", "Alerts and tickets", "admin"], ["backups", "Backups", "admin"], ["compliance", "Compliance", "watch"], ["users", "Users", "admin"], ["audit", "Audit log", "audit"],
  ["settings", "Settings", "admin"], ["account", "Account"],
];
const ALLOW = { analyst: ["analyst"], audit: ["auditor"], watch: ["analyst", "auditor"], person: ["analyst", "member"], admin: [] };
const may = (need) => !need || state.me.role === "admin" || ALLOW[need].includes(state.me.role);

// -- signing in ---------------------------------------------------------------

const token = (t) => el("mark.tok", {}, t);
function gate(...content) {
  app.replaceChildren(el("div.gate", {}, content, el("aside", {},
    el("pre", {}, "Failed login for ", token("[USER_1]"), "\n  on ", token("[HOST_1]"), "\n  from 185.220.101.4\nTFN ", token("[TFN_1]"), "  SSN ", token("[SSN_1]"), "\ncard ", token("[CARD_REDACTED]")),
    el("p", {}, "The AI sees the attack. It does not see your people."))));
  $("input", app)?.focus();
}
const problem = () => el("p.error", { role: "alert" });
const input = (props) => el("input", { type: "text", required: true, ...props });
const form = (title, text, rows, action, send) => {
  const err = problem(), button = el("button.primary", { type: "submit" }, action);
  return el("form", { onsubmit: (e) => { e.preventDefault(); busy(button, "Checking…", send, err); } }, el("h1", {}, title), el("p.soft", {}, text), rows, button, err);
};

async function boot() {
  leave?.();
  leave = null;
  const s = await api("/api/session").catch((e) => ({ error: e.message }));
  if (s.error) return gate(el("div.step", {}, el("h1", {}, "MaskHarbour is not answering"), el("p", {}, s.error), el("button", { onclick: boot }, "Try again")));
  state.me = s;
  if (s.setup) return setup();
  if (s.stage === "code") return code();
  if (s.stage === "password") return password();
  if (s.stage === "enroll") return enroll();
  if (s.stage !== "full") return login();
  state.meta = await api("/api/meta");
  shell();
}

function setup() {
  const c = input({ autocomplete: "off" }), u = input({ autocomplete: "username" }), p = input({ type: "password", autocomplete: "new-password", minLength: 12 });
  gate(form("Set up MaskHarbour", "Create the first admin account.", [
    field("Setup code", c, "Copy it from the terminal where MaskHarbour started."), field("Username", u),
    field("Password", p, "At least 12 characters, with letters and numbers."),
  ], "Create account", async () => { await api("/api/setup", { code: c.value, username: u.value, password: p.value }); boot(); }));
}
function login(note = "Sign in to continue.") {
  const failed = location.hash.startsWith("#/sso-error/") && decodeURIComponent(location.hash.slice(12));
  if (failed) history.replaceState(null, "", "/");
  const u = input({ autocomplete: "username" }), p = input({ type: "password", autocomplete: "current-password" });
  const box = form("MaskHarbour", note, [field("Username", u), field("Password", p)], "Sign in",
    async () => { await api("/api/login", { username: u.value, password: p.value }); boot(); });
  if (state.me?.sso) box.append(el("div.or", {}, "or"), el("a.btn.sso", { href: "/sso/start" }, "Use single sign-on"), state.me.sso_only ? el("p.hint", {}, "Passwords work only for admins here.") : "");
  if (failed) box.append(el("p.error", { role: "alert" }, failed));
  gate(box);
}
function code() {
  const c = input({ autocomplete: "one-time-code", inputMode: "numeric", maxLength: 6 }), err = problem();
  const hint = el("p.hint", {}, "Open your authenticator app and find MaskHarbour.");
  const box = el("div.field.code", {}, el("label", { htmlFor: "otp" }, "6-digit code"), c, hint);
  c.id = "otp";
  const button = el("button.primary", { type: "submit" }, "Continue");
  const swap = el("button.link", { type: "button", onclick: () => {
    c.maxLength = 24; c.inputMode = "text"; c.value = ""; box.classList.remove("code");
    $("label", box).textContent = "Recovery code"; hint.textContent = "Each recovery code works once."; swap.remove(); c.focus();
  } }, "Use a recovery code");
  gate(el("form", { onsubmit: (e) => { e.preventDefault(); busy(button, "Checking…", async () => { try { await api("/api/login/code", { code: c.value }); boot(); } catch (x) { c.value = ""; c.focus(); throw x; } }, err); } },
    el("h1", {}, "Two-factor sign-in"), el("p.soft", {}, `Signing in as ${state.me.user}.`), box, el("div.row.between", {}, button, swap), err,
    el("button.link", { type: "button", onclick: signOut }, "Use another account")));
}
function password() {
  const p = input({ type: "password", autocomplete: "new-password", minLength: 12 });
  gate(form("Choose your own password", "The one you were given works only once.", field("New password", p, "At least 12 characters, with letters and numbers."), "Save password",
    async () => { await api("/api/password", { password: p.value }); boot(); }));
}
function enroll() {
  gate(el("div.step", {}, el("h1", {}, "Turn on two-factor sign-in"), el("p.soft", {}, "Your organisation requires it. It takes a minute."), enrollSteps(boot)));
}
export function enrollSteps(done, start = () => api("/api/mfa/start", {})) {
  const box = el("div", {}, el("p", {}, "Loading…"));
  start().then((d) => {
    const c = input({ inputMode: "numeric", autocomplete: "one-time-code", maxLength: 6 }), err = problem(), b = el("button.primary", { type: "submit" }, "Turn on");
    box.replaceChildren(el("form", { onsubmit: (e) => { e.preventDefault(); busy(b, "Checking…", async () => {
      const r = await api("/api/mfa/confirm", { code: c.value });
      const text = r.recovery.join("\n");
      box.replaceChildren(el("h2", {}, "Save your recovery codes"), el("p", {}, "If you lose your phone, each of these signs you in once. Keep them somewhere safe. They are not shown again."),
        el("ul.codes", {}, r.recovery.map((x) => el("li", {}, x))),
        el("div.row", {}, el("button", { onclick: async () => { try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { toast("Select the codes and copy them"); } } }, "Copy codes"), el("button.primary", { onclick: done }, "I have saved them")));
    }, err); } },
      el("p", {}, "1. Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator or Aegis."),
      el("img.qr", { src: d.qr, alt: "QR code for your authenticator app" }), el("p.hint", {}, "Cannot scan it? Type this key: ", el("span.mono", {}, d.secret.match(/.{4}/g).join(" "))),
      el("div.field.code", {}, el("label", { htmlFor: "newotp" }, "2. Type the 6-digit code it shows"), Object.assign(c, { id: "newotp" })), b, err));
    c.focus();
  }).catch((e) => box.replaceChildren(el("p.error", {}, e.message)));
  return box;
}
async function signOut() {
  await api("/api/logout", {}).catch(() => {});
  boot();
}
setSignedOut(() => { if (state.me?.stage === "full") { state.me = { sso: state.me.sso, sso_only: state.me.sso_only }; leave?.(); leave = null; login("You were signed out. Sign in again to continue."); } });

// -- the app ------------------------------------------------------------------

function menu() {
  const out = [];
  let heading = null;
  for (const n of NAV) {
    if (typeof n === "string") heading = n;
    else if (may(n[2])) {
      if (heading) out.push(el("h2", {}, heading));
      heading = null;
      out.push(el("a", { href: `#/${n[0]}`, "data-id": n[0] }, icon(n[0]), n[1]));
    }
  }
  return out;
}
function shell() {
  const side = el("nav.side", { "aria-label": "Main" }, el("div.brand", {}, "MaskHarbour", el("button.menu", { onclick: () => side.classList.toggle("open") }, "Menu")),
    el("div.links", {}, menu()),
    el("div.foot", {}, el("div.theme", { role: "group", "aria-label": "Theme" }, ["dark", "light"].map((t) => el("button", { "aria-pressed": String(document.documentElement.dataset.theme === t), onclick: (e) => {
      theme(t);
      for (const b of e.target.parentNode.children) b.setAttribute("aria-pressed", String(b === e.target));
    } }, cap(t)))),
    el("button", { onclick: signOut }, icon("leave"), `Sign out ${state.me.user}`),
      el("p.version", {}, `Version ${state.meta.version}`, el("br"), `Released ${state.meta.released}`)));
  app.replaceChildren(el("div.shell", {}, side, el("div.page", {}, el("header.bar", {}, el("span", { id: "where" }), el("span", { id: "status" })), el("main.main", { id: "main" }))));
  route();
}
function status() {
  const m = state.meta, box = $("#status");
  if (box) box.replaceChildren(...(may("watch") ? [el(`i.dot${m.local_llm ? "" : ".out"}`), `AI for logs: ${m.model}, ${m.local_llm ? "on your network" : "online"}`] : []));
}
export async function refreshMeta() { state.meta = await api("/api/meta"); status(); }

async function route() {
  if (state.me?.stage !== "full" || !$("#main")) return;
  const [id, ...args] = location.hash.replace(/^#\/?/, "").split("/");
  const links = NAV.filter(Array.isArray), item = links.find((n) => n[0] === (id === "case" ? "cases" : id)) || links.find((n) => may(n[2]));
  const page = id === "case" ? "case" : item[0];
  const main = $("#main");
  leave?.();
  leave = null;
  $(".side").classList.remove("open");
  document.querySelectorAll(".side a").forEach((a) => (a.dataset.id === item[0] ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  document.title = `${item[1]}, MaskHarbour`;
  const group = NAV.slice(0, NAV.indexOf(item)).filter((n) => typeof n === "string").at(-1);
  $("#where").replaceChildren(...(group ? [el("span.soft", {}, `${group} / `)] : []), item[1]);
  status();
  if (!may(item[2])) return main.replaceChildren(el("p.empty", {}, "Your role does not include this page."));
  try {
    const stops = [];
    const view = await pages[page]({ state, args, onLeave: (f) => stops.push(f), go: (h) => (location.hash = h), reload: route, quiet });
    leave = () => stops.forEach((f) => f());
    main.classList.toggle("wide", page === "chat" && view.classList.contains("chat"));
    main.replaceChildren(view);
    window.scrollTo(0, 0);
  } catch (e) {
    main.classList.remove("wide");
    if (e.status !== 401) main.replaceChildren(el("h1", {}, cap(item[1])), el("p.error", {}, e.message), el("button", { onclick: route }, "Try again"));
  }
}
addEventListener("hashchange", route);
boot();
