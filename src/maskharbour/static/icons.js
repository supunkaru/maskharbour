// Plain line icons, drawn for this app.
const NS = "http://www.w3.org/2000/svg";
const PATHS = {
  dashboard: "M4 20V11M10 20V4M16 20v-6M21 20H3",
  analyze: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13ZM15.3 15.3 20.5 20.5",
  cases: "M3 7V5.5h6L11 8h10v11H3V7",
  events: "M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01",
  sources: "M12 3v11M7.5 9.5 12 14l4.5-4.5M4 15v5h16v-5",
  chat: "M4 5h16v11H10l-4.5 4V16H4V5Z",
  gateway: "M4 8h15M15 4l4 4-4 4M20 16H5M9 12l-4 4 4 4",
  platforms: "M4 4h16v6H4V4ZM4 14h16v6H4v-6ZM7.5 7h.01M7.5 17h.01",
  alerts: "M6 16v-5a6 6 0 0 1 12 0v5l2 2H4l2-2ZM10 21h4",
  backups: "M3 4h18v5H3V4ZM5 9v11h14V9M10 13h4",
  compliance: "M12 3l8 3v6c0 4.5-3.2 7.6-8 9-4.8-1.4-8-4.5-8-9V6l8-3ZM8.5 12l2.5 2.5 4.5-5",
  users: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M16 4.3a3.5 3.5 0 0 1 0 6.4M18 14.4c2.1.8 3.5 2.8 3.5 5.6",
  audit: "M6 3h9l4 4v14H6V3ZM9.5 11h6M9.5 15h6M9.5 7h2",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 9.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM9 19.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4Z",
  account: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4.5 20.5c0-4 3.4-6.5 7.5-6.5s7.5 2.5 7.5 6.5",
  leave: "M10 4H4v16h6M9 12h12M17 8l4 4-4 4",
};
export function icon(name) {
  const s = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("class", "ico");
  s.setAttribute("aria-hidden", "true");
  p.setAttribute("d", PATHS[name]);
  s.append(p);
  return s;
}
