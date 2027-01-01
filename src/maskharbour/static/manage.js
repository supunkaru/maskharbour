// Alert destinations, backups and single sign-on.
import { $, api, ask, busy, check, choose, dialog, el, err, field, panel, size, table, toast, top, when } from "./ui.js";
import { refreshMeta } from "./app.js";

export const pages = {};
const EVERY = [["off", "Off"], ["daily", "Every day"], ["weekly", "Every week"]];

pages.alerts = async ({ state, reload }) => {
  const [list, s] = await Promise.all([api("/api/destinations"), api("/api/settings")]), types = state.meta.destination_types;
  function edit(type, row) {
    const t = types[type], e = err(), name = el("input", { type: "text", maxLength: 60, value: row?.name || "" }), on = check("Turned on", row ? !!row.enabled : true), get = {};
    const level = choose([["critical", "Critical only"], ["high", "High and above"], ["medium", "Medium and above"], ["low", "Low and above"], ["info", "Everything"]], row?.level || "high");
    const rows = t.fields.map(([key, label, hint, secret, options]) => {
      const i = options ? choose(options.map((o) => [o, { starttls: "STARTTLS", tls: "TLS", none: "None", udp: "UDP", tcp: "TCP", no: "No", yes: "Yes" }[o] || o]), row?.config[key] || options[0]) : el("input", { type: secret ? "password" : "text", value: row?.config[key] || "", autocomplete: "off" });
      get[key] = () => i.value;
      return field(label, i, hint);
    });
    const save = el("button.primary", { onclick: () => busy(save, "Saving…", async () => {
      await api(row ? `/api/destinations/${row.id}` : "/api/destinations", { name: name.value, type, level: level.value, enabled: $("input", on).checked, config: Object.fromEntries(Object.entries(get).map(([k, f]) => [k, f()])) }, row ? "PUT" : "POST");
      d.close(); reload(); toast("Saved. Use Test to check it.");
    }, e) }, "Save");
    const d = dialog(row ? `Edit ${row.name}` : `Add ${t.name}`, el("p.soft", {}, t.about), field("Name", name), rows, field("Send", level), on, el("div.row", {}, save, el("button", { onclick: () => d.close() }, "Close")), e);
  }
  const every = choose(EVERY, s.report_every), e = err();
  const b1 = el("button.primary", { onclick: () => busy(b1, "Saving…", async () => { await api("/api/settings", { report_every: every.value }, "PUT"); toast("Saved"); }, e) }, "Save");
  const b2 = el("button", { onclick: () => busy(b2, "Sending…", async () => { const r = await api("/api/report", {}); toast(`Sent to ${r.sent} email destination${r.sent === 1 ? "" : "s"}`); reload(); }, e) }, "Send one now");
  return el("div.stack", {}, top("Alerts and tickets", "Tell your team or open a ticket when something serious is found. Messages say what kind of problem it is, never who or where."),
    panel("Where alerts go", table(["Destination", "Sends", "Status", "Last sent", ""], list.map((r) => el("tr", {}, el("td", {}, el("strong", {}, r.name), el("div.small.soft", {}, types[r.type].name)), el("td", {}, r.level === "info" ? "Everything" : r.level === "critical" ? "Critical" : `${r.level[0].toUpperCase() + r.level.slice(1)} and above`),
      el("td", {}, r.last_error ? el("span.bad", {}, r.last_error) : r.enabled ? el("span.good", {}, "On") : el("span.soft", {}, "Off")), el("td.soft", {}, when(r.last_sent)),
      el("td", {}, el("div.row", {}, el("button", { onclick: async (x) => { await busy(x.target, "Testing…", async () => { await api(`/api/destinations/${r.id}/test`, {}); toast("Sent. Check that it arrived."); }); reload(); } }, "Test"), el("button", { onclick: () => edit(r.type, r) }, "Edit"),
        el("button.danger", { onclick: async () => { if (await ask(`Delete ${r.name}?`, "Alerts stop going there.", "Delete")) { await api(`/api/destinations/${r.id}`, undefined, "DELETE"); reload(); } } }, "Delete"))))), "Nothing yet. Add one below.")),
    panel("Summary by email", el("p.soft", {}, "Counts of events, findings and hidden values, sent at 8 in the morning. A weekly one goes out on Monday."), el("div.row", {}, every, b1, b2), e),
    panel("Add a destination", el("ul.list", {}, Object.entries(types).map(([k, t]) => el("li", {}, el("div.row.between", {}, el("div", {}, el("strong", {}, t.name), el("div.soft.small", {}, t.about)), el("button", { onclick: () => edit(k) }, "Add")))))));
};

pages.backups = async ({ reload }) => {
  const [b, s] = await Promise.all([api("/api/backups"), api("/api/settings")]), e = err(), e2 = err(), set = !!s.backup_passphrase;
  const phrase = el("input", { type: "password", autocomplete: "new-password", value: s.backup_passphrase }), every = choose(EVERY, s.backup_every), keep = el("input", { type: "number", min: 1, value: s.backup_keep }), dir = el("input", { type: "text", value: s.backup_dir, placeholder: b.folder });
  const save = el("button.primary", { onclick: () => busy(save, "Saving…", async () => { await api("/api/settings", { backup_passphrase: phrase.value, backup_every: every.value, backup_keep: Number(keep.value), backup_dir: dir.value.trim() }, "PUT"); await refreshMeta(); reload(); toast("Saved"); }, e) }, "Save");
  const now = el("button.primary", { disabled: !set, onclick: () => busy(now, "Backing up…", async () => { await api("/api/backups", {}); await refreshMeta(); reload(); toast("Backup made and checked"); }, e2) }, "Back up now");
  return el("div.stack", {}, top("Backups", "One encrypted file with everything: accounts, cases, chats, settings and keys.", now), e2,
    el("p.note", {}, "Keep the passphrase somewhere outside this server, such as a password manager. Without it a backup cannot be opened by anyone."),
    el("div.grid.two", {}, panel("Schedule", field("Passphrase", phrase, "At least 12 characters. Backups made earlier keep the passphrase they were made with."), field("Make a backup", every), field("Keep this many", keep, "Older ones are deleted."), field("Folder", dir, "A folder on another disk or a network share protects you better if this machine fails."), save, e),
      panel("To restore", el("p", {}, "Stop MaskHarbour, then run this on the server:"), el("pre.auto", { tabIndex: 0 }, ".venv/bin/maskharbour restore-backup FILE"), el("p.hint", {}, "It asks for the passphrase, checks the whole file first, and moves your current data aside instead of deleting it."))),
    panel("Backups", table(["Made", "File", "Size", ""], b.files.map((f) => el("tr", {}, el("td.nowrap", {}, when(f.at)), el("td.mono", {}, f.name), el("td.nowrap", {}, size(f.size)), el("td", {}, el("div.row", {}, el("a.btn", { href: `/api/backups/${f.name}`, download: f.name }, "Download"),
      el("button", { onclick: (x) => busy(x.target, "Checking…", async () => { await api(`/api/backups/${f.name}/check`, {}); toast("This backup is complete and can be opened"); }) }, "Check"),
      el("button.danger", { onclick: async () => { if (await ask("Delete this backup?", f.name, "Delete backup")) { await api(`/api/backups/${f.name}`, undefined, "DELETE"); reload(); } } }, "Delete"))))), set ? "No backups yet." : "Set a passphrase first, then make your first backup.")));
};
