// Small SVG charts. Every number a tooltip shows is also in the table under the chart.
import { el, table } from "./ui.js";

const NS = "http://www.w3.org/2000/svg";
const svg = (tag, props, ...kids) => {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props)) n.setAttribute(k, v);
  n.append(...kids);
  return n;
};
const short = (n) => (n >= 1e6 ? `${+(n / 1e6).toFixed(1)}M` : n >= 1e4 ? `${+(n / 1e3).toFixed(1)}K` : n.toLocaleString());
const day = (d) => new Date(`${d}T12:00`).toLocaleDateString([], { day: "numeric", month: "short" });
const color = (node, c) => { node.classList.add(c); return node; };
const legend = (series) => el("ul.legend", {}, series.map((s) => el("li", {}, color(el("i"), s.color), s.name)));
const data = (heads, rows) => el("details.data", {}, el("summary", {}, "Show as a table"), table(heads, rows.map((r) => el("tr", {}, r.map((x) => el("td", {}, typeof x === "number" ? x.toLocaleString() : x)))), "Nothing yet."));

function step(max) { // a round number, and never part of one
  const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw));
  return Math.max(1, [1, 2, 5, 10].map((m) => m * p).find((s) => s >= raw));
}
function tooltip(box) {
  const tip = el("div.tip", { hidden: true, role: "status" });
  box.append(tip);
  return {
    hide: () => (tip.hidden = true),
    show: (x, title, rows) => {
      tip.replaceChildren(el("span", {}, title), ...rows.map(([c, n, name]) => el("div", {}, color(el("i"), c), el("strong", {}, n.toLocaleString()), el("span", {}, name))));
      tip.hidden = false;
      tip.style.left = `${Math.max(0, Math.min(x, box.clientWidth - tip.offsetWidth))}px`;
    },
  };
}

/** Stacked columns, one for each day. series: [{key, name, color}] */
export function columns(days, rows, series, label) {
  const total = rows.map((r) => series.reduce((t, s) => t + r[s.key], 0)), box = el("div.chart"), H = 210, B = 24, L = 44, T = 8;
  if (!total.some(Boolean)) return el("p.empty", {}, "Nothing in this period yet.");
  const s = step(Math.max(...total)), top = Math.ceil(Math.max(...total) / s) * s, y = (n) => T + (H - T - B) * (1 - n / top);
  const tip = tooltip(box);
  let old = 0;
  const draw = () => {
    const W = Math.max(260, box.clientWidth);
    if (W === old) return;
    old = W;
    const band = (W - L) / days.length, w = Math.min(24, Math.max(2, band - 2)), g = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "group", "aria-label": label });
    for (let v = 0; v <= top; v += s) g.append(svg("line", { x1: L, x2: W, y1: y(v), y2: y(v), class: v ? "gridline" : "base" }), svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, short(v)));
    const every = Math.ceil(days.length / Math.max(2, Math.floor((W - L) / 68)));
    days.forEach((d, i) => {
      const x = L + i * band + (band - w) / 2, last = series.filter((q) => rows[i][q.key]).at(-1);
      let sum = 0;
      for (const q of series) {
        const n = rows[i][q.key];
        if (!n) continue;
        const from = y(sum), to = y(sum + n), h = Math.max(1, from - to - (q === last ? 0 : 2)), r = q === last ? Math.min(4, w / 2, h) : 0, t = from - h;
        g.append(svg("path", { class: q.color, d: `M${x} ${from}V${t + r}Q${x} ${t} ${x + r} ${t}H${x + w - r}Q${x + w} ${t} ${x + w} ${t + r}V${from}Z` }));
        sum += n;
      }
      if ((days.length - 1 - i) % every === 0) g.append(svg("text", { x: Math.min(x + w / 2, W - 18), y: H - 6, "text-anchor": "middle" }, day(d)));
      const names = series.map((q) => [q.color, rows[i][q.key], q.name]).reverse(), slot = svg("rect", { x: L + i * band, y: T, width: band, height: H - T - B, class: "slot", tabindex: total[i] ? 0 : -1, role: "img", "aria-label": `${day(d)}: ${names.map((q) => `${q[1]} ${q[2]}`).join(", ")}` });
      const show = () => tip.show(L + i * band + (i > days.length / 2 ? -170 : band + 6), day(d), names);
      slot.addEventListener("pointerenter", show); slot.addEventListener("focus", show);
      slot.addEventListener("pointerleave", tip.hide); slot.addEventListener("blur", tip.hide);
      g.append(slot);
    });
    box.querySelector("svg")?.remove();
    box.prepend(g);
  };
  new ResizeObserver(draw).observe(box);
  return el("div", {}, series.length > 1 && legend(series), box, data(["Day", ...series.map((q) => q.name)], days.map((d, i) => [day(d), ...series.map((q) => rows[i][q.key])]).reverse()));
}

/** Longest first, with the number at the end of each bar. */
export function ranked(rows, head, empty, colorOf = () => "c1") {
  if (!rows.length) return el("p.empty", {}, empty);
  const max = Math.max(...rows.map((r) => r.n)), sum = rows.reduce((t, r) => t + r.n, 0);
  return el("div", {}, el("div.rank", {}, rows.map((r) => {
    const bar = color(el("i"), colorOf(r));
    bar.style.width = `calc((100% - 64px) * ${r.n / max})`;
    return [el("span", {}, r.name), el("div", { title: `${r.name}: ${r.n.toLocaleString()}, ${Math.round((100 * r.n) / sum)}% of those shown` }, bar, el("span", {}, short(r.n)))];
  })), data([head, "Count"], rows.map((r) => [r.name, r.n])));
}

/** One whole, split into parts. */
export function split(parts, empty) {
  const all = parts.filter((p) => p.n), sum = all.reduce((t, p) => t + p.n, 0);
  if (!sum) return el("p.empty", {}, empty);
  const bar = el("div.split", { role: "img", "aria-label": all.map((p) => `${p.name} ${p.n}`).join(", ") }, all.map((p) => { const d = color(el("div", { title: `${p.name}: ${p.n}, ${Math.round((100 * p.n) / sum)}%` }), p.color); d.style.flex = `${p.n} 1 0`; return d; }));
  return el("div", {}, bar, el("ul.legend", {}, all.map((p) => el("li", {}, color(el("i"), p.color), `${p.name}, ${p.n.toLocaleString()} (${Math.round((100 * p.n) / sum)}%)`))));
}
