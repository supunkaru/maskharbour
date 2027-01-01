// Choose which AI reads the logs. Used on New analysis, Events and Ask again.
import { api, ask, el, field, toast } from "./ui.js";
import { refreshMeta } from "./app.js";

const KEY = "logmodel";
const saved = () => { try { return localStorage.getItem(KEY) || ""; } catch { return ""; } };

export function modelPicker(state, label = "AI model") {
  const select = el("select", { "aria-label": "AI model", onchange: () => { try { localStorage.setItem(KEY, select.value); } catch { /* private mode */ } note(); } }), hint = el("p.hint");
  const online = () => (select.value ? !state.meta.platforms.find((p) => select.value.startsWith(`${p.slug}/`))?.local : !state.meta.local_llm);
  function note() {
    const m = state.meta, blocked = !m.allow_remote && m.platforms.some((p) => !p.local);
    hint.replaceChildren(online() ? "Online. The masked logs leave your network." : "On your network. Nothing leaves it.", " ",
      blocked ? (state.me.role === "admin" ? el("button.link", { type: "button", onclick: allow }, "Allow online AI for logs") : "An admin can allow online AI for logs.") : "");
  }
  function fill() {
    const m = state.meta, want = select.value || saved();
    select.replaceChildren(el("option", { value: "" }, `Default: ${m.model}${m.local_llm ? "" : ", online"}`),
      ...m.platforms.map((p) => el("optgroup", { label: p.name + (p.local ? "" : m.allow_remote ? ", online" : ", online, not allowed for logs yet"), disabled: !p.local && !m.allow_remote }, p.models.map((x) => el("option", { value: `${p.slug}/${x}` }, `${p.slug} / ${x}`)))));
    const pick = [...select.options].find((o) => o.value === want && !o.parentNode.disabled);
    select.value = pick ? want : "";
    note();
  }
  async function allow() {
    if (!(await ask("Allow online AI for logs?", "Masked logs will be sent to the online service you choose, under its own terms. Masking can miss things, so check the masked text first. This applies to everyone, and you can turn it off in Settings, AI for logs.", "Allow it"))) return;
    try { await api("/api/settings", { allow_remote_llm: true }, "PUT"); await refreshMeta(); fill(); toast("Online AI is now allowed for logs"); } catch (e) { toast(e.message); }
  }
  fill();
  const box = field(label, select);
  box.append(hint);
  return { box, value: () => select.value };
}
