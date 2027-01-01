"""Case and compliance reports as Markdown or a printable HTML page."""

import html
import re
import time


def _when(t: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def _code(text: str) -> str:
    fence = "`" * max(3, *(len(m) + 1 for m in re.findall(r"`+", text)), 3)
    return f"{fence}text\n{text}\n{fence}"


def _plain(text: str) -> str:
    """Log text is untrusted, so stop it from adding links, images or HTML to a report."""
    text = re.sub(r"https?://", lambda m: m.group().replace("tt", "xx"), text, flags=re.I)
    return re.sub(r"([\\`*_\[\]<>|!#])", r"\\\1", text.replace("\n", " "))


def case_markdown(case: dict, real: bool) -> str:
    a = case["analyses"][0]
    answer, found = (a.get("answer_real"), a["findings_real"]) if real else (a["answer"], a["findings"])
    out = [f"# {_plain(case['title_real'] if real else case['title'])}", ""]
    out += [f"- Created: {_when(case['created'])}", f"- Case: {case['id']}"]
    out += [f"- Values: {'real' if real else 'masked. Tokens such as USER_1 stand for hidden values'}", ""]
    if answer:
        out += [f"## Verdict: {answer['verdict']}, {a['severity']} severity", "", _plain(answer["summary"]), "",
                f"*Written by an AI model ({_plain(a['model'])}). Check it before you act.*", ""]  # fmt: skip
        for title, key in (("Evidence", "evidence"), ("Next steps", "recommended_actions")):
            if answer[key]:
                out += [f"## {title}", "", *(f"- {_plain(x)}" for x in answer[key]), ""]
    if found:
        out += ["## Built-in checks", ""]
        for f in found:
            tag = f" ({f['technique']} {f['name']})" if f["technique"] else ""
            out.append(f"- **{f['severity']}**: {f['title']}{tag}. {_plain(f['detail'])} Lines {', '.join(map(str, f['lines']))}")
        out.append("")
    if a["techniques"]:
        out += ["## MITRE ATT&CK", ""]
        out += [f"- {t['id']} {t['name'] or '(not in the built-in list, check this ID)'}" for t in a["techniques"]] + [""]
    iocs = a["indicators_real"] if real else a["indicators"]
    if iocs:
        out += ["## Indicators", ""]
        for kind, items in iocs.items():
            safe = [x.replace("http", "hxxp").replace(".", "[.]") if kind in ("url", "domain", "ip") else x for x in items]
            out += [f"**{kind}**", "", _code("\n".join(safe)), ""]
    out += ["## Logs", "", _code(a["text_real"] if real else a["text"]), ""]
    return "\n".join(out)


def compliance_markdown(items: list[dict]) -> str:
    out = ["# MaskHarbour compliance evidence", "", f"Created {_when(time.time())}. This shows how MaskHarbour itself is set up. "
           "It is supporting evidence, not a certificate or an audit result.", ""]  # fmt: skip
    for f in items:
        out += [f"## {f['name']}", "", f"{f['met']} of {len(f['controls'])} technical controls in place. Source: {f['source']}", "",
                "| Control | What it asks for | Status | Evidence |", "|---|---|---|---|"]  # fmt: skip
        for c in f["controls"]:
            evidence = "; ".join(x["text"] for x in c["checks"])
            out.append(f"| {c['ref']} | {c['text']} | {'In place' if c['ok'] else 'Needs work'} | {evidence} |")
        out += ["", "Still up to you:", "", *(f"- {y}" for y in f["yours"]), ""]
    return "\n".join(out)


_CSS = "body{font:15px/1.55 system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;color:#16211d}pre{background:#f3f5f4;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd6d1;padding:6px 8px;text-align:left;vertical-align:top}h1{font-size:24px}h2{font-size:18px;margin-top:28px}@media print{body{margin:0}h2{break-after:avoid}}"


def to_html(md: str) -> str:
    """Convert the small Markdown subset used above. Everything is escaped first."""
    body, in_code, fence, in_list, in_table = [], False, "", False, False

    def inline(t: str) -> str:
        t = html.escape(re.sub(r"\\([\\`*_\[\]<>|!#])", lambda m: chr(0xE000 + ord(m[1])), t), quote=True)
        t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"\*(.+?)\*", r"<em>\1</em>", t)
        return re.sub("[\ue000-\ue07f]", lambda m: html.escape(chr(ord(m[0]) - 0xE000)), t)

    for line in md.split("\n"):
        if in_code:
            if line == fence:
                body.append("</pre>")
                in_code = False
            else:
                body.append(html.escape(line))
            continue
        if in_list and not line.startswith("- "):
            body.append("</ul>")
            in_list = False
        if in_table and not line.startswith("|"):
            body.append("</table>")
            in_table = False
        if m := re.fullmatch(r"(`{3,})text", line):
            in_code, fence = True, m[1]
            body.append("<pre>")
        elif line.startswith("- "):
            if not in_list:
                body.append("<ul>")
                in_list = True
            body.append(f"<li>{inline(line[2:])}</li>")
        elif line.startswith("|---"):
            continue
        elif line.startswith("|"):
            tag = "td" if in_table else "th"
            if not in_table:
                body.append("<table>")
                in_table = True
            body.append("<tr>" + "".join(f"<{tag}>{inline(c.strip())}</{tag}>" for c in line.strip("|").split("|")) + "</tr>")
        elif m := re.match(r"(#{1,2}) (.*)", line):
            body.append(f"<h{len(m[1])}>{inline(m[2])}</h{len(m[1])}>")
        elif line:
            body.append(f"<p>{inline(line)}</p>")
    if in_list:
        body.append("</ul>")
    if in_table:
        body.append("</table>")
    return f'<!doctype html><html lang="en"><meta charset="utf-8"><title>MaskHarbour report</title><style>{_CSS}</style><body>' + "\n".join(body) + "</body></html>"
