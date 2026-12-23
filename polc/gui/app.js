"use strict";
// The policy text is the only source of truth. Every button edits that text, the server checks it, and the
// page redraws from the answer. Nothing here decides what a rule means.
const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
let meta = {templates: [], services: []}, text = "", base = "", last = null, seq = 0, timer = 0, checking = null;
const past = [], future = [];

// ---- language: English is written in the code and the page, ar.json holds the Arabic ----------------------------------
let dict = null;
const RAW = new Set(["b", "code", "pre", "option"]);     // names, addresses and policy text are never translated
const isolate = (s) => /[A-Za-z0-9]/.test(s) ? "\u2068" + s + "\u2069" : s;   // keeps Latin text in order inside Arabic
function t(s) {                          // in a pattern, $1 is copied as it is and {1} is translated too
  const k = typeof s === "string" ? s.trim() : ""; if (!dict || !k) return s;
  if (Object.hasOwn(dict.exact, k)) return s.replace(k, () => dict.exact[k]);
  for (const [re, out] of dict.patterns) { const m = re.exec(k); if (m) return s.replace(k, () => out.replace(/\$(\d)|\{(\d)\}/g, (_, a, b) => a ? isolate(m[a] || "") : t(m[b] || ""))); }
  return s;
}
const translate = t;                     // for places where t is a local name
const raw = (s) => document.createTextNode(s);   // policy text and names: shown exactly as written
function translatePage() {
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, (n) => n.parentElement.closest("code, pre, textarea, script") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT);
  while (walk.nextNode()) walk.currentNode.data = t(walk.currentNode.data);
  for (const a of ["title", "aria-label", "placeholder"]) document.querySelectorAll(`[${a}]`).forEach(e => e.setAttribute(a, t(e.getAttribute(a))));
}

// ---- small helpers ------------------------------------------------------------------------------------------
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (let [k, v] of Object.entries(props || {})) {
    if (k === "title" || k === "aria-label") v = t(v);
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k in e) e[k] = v; else e.setAttribute(k, v);
  }
  e.append(...kids.filter(k => k !== null && k !== undefined && k !== false).map(k => RAW.has(tag) ? k : t(k)));
  return e;
}
function sv(tag, attrs, ...kids) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  e.append(...kids); return e;
}
const icon = (d) => sv("svg", {viewBox: "0 0 24 24", "aria-hidden": "true"}, sv("path", {d}));
const ICON = {up: "M12 19V5M6 11l6-6 6 6", down: "M12 5v14M6 13l6 6 6-6", edit: "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
              del: "M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13", grip: "M9 6h.01M15 6h.01M9 12h.01M15 12h.01M9 18h.01M15 18h.01"};
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } },
                set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window: nothing is remembered */ } } };
async function api(path, body) {
  try {
    const r = await fetch(path, body === undefined ? {} :
      {method: "POST", headers: {"Content-Type": "application/json", "X-Polc": "1"}, body: JSON.stringify(body)});
    return await r.json();
  } catch { return {ok: false, offline: true, summary: "The program behind this page has stopped. Start it again, then reload the page."}; }
}
function toast(msg, undoable = true) {
  const t = $("toast"); t.hidden = false; t.firstElementChild.textContent = translate(msg); t.lastElementChild.hidden = !undoable;
  clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 6000);
}

// ---- text, undo and checking ----------------------------------------------------------------------------------
function setText(next, msg, whole) {      // whole: a complete new text, not an edit made from the drawn line numbers
  if (next === text) return Promise.resolve();
  if (!whole && last && last.text !== text) { toast("Still checking your last change. Try again.", false); return Promise.resolve(); }
  past.push(text); if (past.length > 200) past.shift(); future.length = 0;
  return show(next, msg);
}
function show(next, msg) {
  text = next; if ($("policy").value !== next) $("policy").value = next;
  $("undo").disabled = !past.length; $("redo").disabled = !future.length;
  store.set("policy", next); paint(); if (msg) toast(msg);
  return checking = compile();
}
function undo() { if (past.length) { future.push(text); show(past.pop()); $("toast").hidden = true; } }
function redo() { if (future.length) { past.push(text); show(future.pop()); } }

async function compile() {
  const mine = ++seq, res = await api("/api/compile", {text});
  if (mine !== seq) return;            // a newer edit is already being checked
  if (res.offline || !res.model) { status("bad", "Stopped", res.summary || res.error); return; }
  last = res; last.text = text; draw();
}
function status(cls, short, long) {
  $("pill").className = "pill " + cls; $("pill").textContent = t(short);
  $("status").className = "status " + cls; $("status").textContent = t(long);
}

// Line numbers are only right once the last change is checked, so a save waits for that and looks its line up again.
async function settled() { for (let i = 0; i < 5 && last && last.text !== text; i++) await checking; }
const again = (list, x) => x && (list.find(y => (y.id || y.name) === (x.id || x.name)) || x);

// ---- editing the text line by line --------------------------------------------------------------------------------
const lines = () => text.split("\n");
const M = () => last ? last.model : {rules: [], nets: [], ports: [], nat: [], zones: [], times: [], settings: {}};
const comment = (l) => { const i = l.indexOf("#"); return i < 0 ? "" : "   " + l.slice(i).trimEnd(); };
function moveRule(from, to) {            // positions in the rule list; `to` is the position it ends up in
  const rs = M().rules; if (from === to || !rs[from] || !rs[to]) return;
  if (rs[from].from || rs[to].from) return toast("Rules of an included file stay where they are. Edit that file instead.", false);
  const l = lines(), [row] = l.splice(rs[from].line - 1, 1);
  l.splice(rs[to].line - 1, 0, row);
  moveRule.flash = rs[from].id; setText(l.join("\n"), `Moved ${rs[from].id}`);
}
function dropLine(n, msg) { const l = lines(); l.splice(n - 1, 1); setText(l.join("\n"), msg); }
function insertAt(l, kind, row) {        // after the last line of the same kind, else before the first rule, else at the end
  const at = l.map((x, i) => new RegExp(`^\\s*${kind}\\s`).test(x) ? i : -1).filter(i => i >= 0).pop();
  const first = l.findIndex(x => /^\s*rule\s/.test(x));
  if (at !== undefined) l.splice(at + 1, 0, row);
  else if (kind !== "rule" && first >= 0) l.splice(first, 0, row, "");
  else { while (l.length && !l[l.length - 1].trim()) l.pop(); l.push("", row, ""); }
  return l;
}

// ---- drawing --------------------------------------------------------------------------------------------------------
function draw() {
  const r = last, w = r.warnings.length, e = r.errors.length, name = (M().settings.name || {}).value || "untitled";
  $("doc-name").textContent = name; document.querySelectorAll(".fname").forEach(x => { x.textContent = name + ".nft"; }); for (const [c, end] of [[".sname", ".sh"], [".polname", ".pol"]]) document.querySelectorAll(c).forEach(x => { x.textContent = name + end; }); document.querySelectorAll(".pname").forEach(x => { x.textContent = name; });
  if (!r.ok) status("bad", plural(e, "error"), `${plural(e, "error")} to fix. No firewall file is made until then.`);
  else if (w) status("warn", plural(w, "warning"), `It works, with ${plural(w, "warning")} to look at.`);
  else status("ok", "Checked", `${plural(r.rules, "rule")} checked. The firewall file matches this policy.`);
  $("guards").textContent = t(isInput() ? "This policy protects the machine it is loaded on. Its own programs can always talk to each other." : isOutput() ? "This policy decides what the machine it is loaded on may open by itself." : "This policy filters traffic that passes through a gateway, from one network to another.");
  $("download").disabled = $("script").disabled = $("download2").disabled = $("copy").disabled = !r.ok;
  drawIssues(); drawRules(); drawNames(); drawSettings(); drawScene($("scene")); drawScene($("scene-test")); drawAccess(); drawFile(); drawTries(); paint();
}
function say1(d) {                      // in Arabic, a message without its own translation gets the meaning of its code first
  const own = t(d.plain); if (!dict || own !== d.plain) return [el("div", {}, own.charAt(0).toUpperCase() + own.slice(1))];
  return [el("div", {}, dict.codes[d.code] || d.code), el("div", {class: "help", dir: "ltr"}, d.plain)];
}
function drawIssues() {
  $("issues").replaceChildren(...last.errors.concat(last.warnings).map(d => el("li", {},
    d.line && d.file !== docName() + ".pol" ? el("span", {class: "where"}, `${d.file}, line ${d.line}`) : d.line ? el("button", {class: "where", onclick: () => goLine(d.line)}, `Line ${d.line}`) : null,
    ...say1(d), d.help && !d.fixes.length ? el("div", {class: "help"}, "How to fix: " + d.help) : null,
    ...d.fixes.map(f => el("button", {class: "fix", onclick: () => setText(f.text, f.label + ": done")}, f.label, el("small", {}, f.effect))))));
}
function goLine(n) {
  mode("text"); const t = $("policy"), l = lines(), start = l.slice(0, n - 1).join("\n").length + (n > 1 ? 1 : 0);
  t.focus(); t.setSelectionRange(start, start + l[n - 1].length); t.scrollTop = Math.max(0, (n - 6) * 22); syncScroll();
}
const isDead = (r) => /^shadowed|expired/.test(r.status || "");
function state(r) {
  if (r.status === "expired") return "Expired, not in the firewall file";
  if (/^shadowed/.test(r.status || "")) return `Never runs: ${r.decided_first_by.join(", ")} decides first`;
  return null;
}
const noPort = (p) => !["tcp", "udp", "sctp", "icmp"].includes(p);
const service = (r) => r.proto === "all" ? t("everything") : noPort(r.proto) ? r.proto.toUpperCase() : r.proto === "icmp" ? (r.ports.join() === "echo-request" ? "ping" : r.ports[0] === "any" ? t("any ICMP") : r.ports.join(", ")) :
  (r.ports[0] === "any" ? t("any port") : r.ports.join(", "));
const word = (n) => n === "any" ? t("anywhere") : n === "self" ? t("this machine") : n;
const side = (r, k) => r[k + "_not"] ? [`not ${r[k].join(", ")}${r[k + "_in"].length ? " in " + r[k + "_in"].join(", ") : ""}`] : r[k + "_in"].length ? r[k].map(n => `${n} in ${r[k + "_in"].join(", ")}`) : r[k];   // what one side of a rule is called
const zoneNamed = (n) => M().zones.find(z => z.name === n);
const isInput = () => (M().settings.direction || {}).value === "input", isOutput = () => (M().settings.direction || {}).value === "output";
const hasIn = () => M().zones.length > 0 && !isOutput(), hasOut = () => M().zones.length > 0 && !isInput();
const limitSays = (x) => (x.kind === "limit" ? `at most ${x.value}` : `at most ${x.value} open`) + (x.each ? " for each sender" : "");
function drawRules() {
  const rs = M().rules, act = (a) => ({allow: "Allow", deny: "Block", reject: "Refuse"})[a] || a;
  $("rule-list").replaceChildren(...rs.map((r, i) => {
    const b = (ic, label, fn, off) => el("button", {title: label, "aria-label": `${label} ${r.id}`, onclick: fn, disabled: !!off}, icon(ICON[ic]));
    const li = el("li", {class: `rule ${r.action === "allow" ? "allow" : "deny"} ${isDead(r) ? "dead" : ""} ${moveRule.flash === r.id ? "flash" : ""}`},
      el("span", {class: "grip", title: "Drag to change the order", draggable: !r.from}, icon(ICON.grip)),
      el("span", {class: `badge ${r.action === "allow" ? "allow" : "deny"}`}, act(r.action)),
      el("div", {}, el("div", {class: "who"}, raw(side(r, "src").map(word).join(", ")), el("span", {class: "arrow"}, "to"), raw(side(r, "dst").map(word).join(", "))),
        el("div", {class: "meta"}, el("b", {}, r.id), el("span", {}, service(r) + (r.proto === "icmp" || r.proto === "all" || noPort(r.proto) ? "" : ` (${r.proto.toUpperCase()})`)),
          r.log && el("span", {}, "logged"), r.during && el("span", {}, `during ${r.during}`), ...r.limits.map(x => el("span", {}, limitSays(x))), r.expires && el("span", {}, `until ${r.expires}`),
          r.status === "partial-overlap" && el("span", {title: `Still decides: ${r.still_decides}`}, `after ${r.decided_first_by.join(", ")}`),
          state(r) && el("span", {class: "state"}, state(r)))),
      r.from ? el("div", {class: "tools hint"}, `from ${r.from}`) : el("div", {class: "tools"}, b("up", "Move up", () => moveRule(i, i - 1), i === 0), b("down", "Move down", () => moveRule(i, i + 1), i === rs.length - 1),
        b("edit", "Edit", () => ruleDialog(r)), b("del", "Delete", () => dropLine(r.line, `Deleted ${r.id}`))));
    li.addEventListener("mouseenter", () => focusRule(r.id)); li.addEventListener("mouseleave", () => focusRule(null));
    li.addEventListener("dragstart", (e) => { drawRules.from = i; li.classList.add("drag"); e.dataTransfer.setDragImage(li, 10, 20); e.dataTransfer.setData("text/plain", r.id); });
    li.addEventListener("dragend", () => { li.classList.remove("drag"); drawRules.from = null; });
    li.addEventListener("dragover", (e) => { if (drawRules.from != null) { e.preventDefault(); li.classList.add("over"); } });
    li.addEventListener("dragleave", () => li.classList.remove("over"));
    li.addEventListener("drop", (e) => { e.preventDefault(); li.classList.remove("over"); const f = drawRules.from; if (f != null) moveRule(f, f < i ? Math.max(f, i - 1) : i); });
    return li;
  }));
  moveRule.flash = null;
  const d = M().settings.default, v = d && d.value;
  $("default-row").replaceChildren(el("span", {class: `badge ${v === "allow" ? "allow" : "deny"}`}, v === "allow" ? "Allow" : "Block"),
    el("span", {}, "Everything else, when no rule above fits"),
    el("button", {disabled: !d || !!d.from, onclick: () => { const l = lines(); l[d.line - 1] = l[d.line - 1].replace(/^(\s*default\s+)\S+/, `$1${v === "allow" ? "deny" : "allow"}`);
      setText(l.join("\n"), v === "allow" ? "Everything else is now blocked" : "Careful: everything else is now allowed"); }}, v === "allow" ? "Change to block" : "Change to allow"));
  $("add-nat").hidden = isInput() || isOutput();
  $("nat").replaceChildren(...(M().nat.length ? [el("div", {class: "panel"}, el("h2", {}, "Address translation (NAT)"),
    el("ul", {class: "names"}, ...M().nat.map(n => el("li", {}, el("div", {}, el("b", {}, n.id), el("div", {}, natSays(n))),
      el("div", {class: "tools"}, el("button", {title: "Edit", "aria-label": `Edit ${n.id}`, onclick: () => natDialog(n)}, icon(ICON.edit)),
        el("button", {title: "Delete", "aria-label": `Delete ${n.id}`, onclick: () => dropLine(n.line, `Deleted ${n.id}`)}, icon(ICON.del)))))))] : []));
}
function drawNames() {
  const used = new Set(M().rules.flatMap(r => [...r.src, ...r.dst, ...r.src_in, ...r.dst_in, ...r.ports, r.during]).concat(M().nat.flatMap(n => n.text.split(/[\s,]+/))));
  for (const [kind, box] of [["nets", "nets"], ["ports", "ports"], ["zones", "zones"], ["times", "times"]]) {
    const k = kind.slice(0, -1);
    $(box).replaceChildren(...(M()[kind].length ? M()[kind].map(n => el("li", {},
      el("div", {}, el("b", {}, n.name), el("code", {}, n.values.length > 6 ? `${n.values.slice(0, 5).join(", ")} and ${n.values.length - 5} more` : n.values.join(", ")), !used.has(n.name) && el("div", {class: "unused"}, "Not used by any rule")),
      n.from ? el("div", {class: "tools hint"}, `from ${n.from}`) : el("div", {class: "tools"}, el("button", {title: "Edit", "aria-label": `Edit ${n.name}`, onclick: () => nameDialog(k, n)}, icon(ICON.edit)),
        el("button", {title: used.has(n.name) ? "Used by a rule, so it can't be deleted" : "Delete", "aria-label": `Delete ${n.name}`, disabled: used.has(n.name), onclick: () => dropLine(n.line, `Deleted ${n.name}`)}, icon(ICON.del))))) :
      [el("li", {class: "hint"}, k === "net" ? "No names yet. Give your networks names so rules read like sentences." : k === "zone" ? "Optional. A zone names the network cards of one part of the network, such as lan or wan." : k === "time" ? "Optional. Name your opening hours to use them in rules." : "No names yet.")]));
  }
  drawZoneLists();
}

// ---- the gate drawing: sources, the rules in reading order, destinations ----------------------------------------------
const MAX_NODES = 12, MAX_DRAWN = 14;
function drawScene(box) {
  const rs = M().rules.slice(0, MAX_DRAWN), more = M().rules.length - rs.length;
  if (!rs.length) { box.replaceChildren(el("p", {class: "empty"}, "No rules yet, so the default action decides everything. Add a rule to see it here.")); return; }
  const uniq = (k) => [...new Set(rs.flatMap(r => side(r, k)))].slice(0, MAX_NODES), S = uniq("src"), D = uniq("dst");
  const rows = Math.max(S.length * 50, D.length * 50, (rs.length + 1) * 34), H = rows + 84, W = 1000, top = 58, NW = 210;
  const ys = (n, step) => { const o = top + (rows - n * step) / 2; return (i) => o + i * step + step / 2; };
  const yS = ys(S.length, 50), yD = ys(D.length, 50), yR = ys(rs.length + 1, 34), GX = 400, GW = 200;
  const vals = Object.fromEntries([...M().nets, ...M().zones].map(n => [n.name, n.values])), about = (n) => vals[n] || vals[n.split(" in ")[0]];
  const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + "…" : s;
  const node = (n, x, y) => { const v = n === "any" ? t("every address") : n === "self" ? t("runs this firewall") : (about(n) || []).join(", ");
    return sv("g", {class: "node"}, sv("title", {}, `${n} ${v}`), sv("rect", {x, y: y - 20, width: NW, height: 40, rx: 9}),
      Object.assign(sv("text", {x: x + 13, y: v ? y - 2 : y + 5}), {textContent: cut(word(n), 25)}), Object.assign(sv("text", {x: x + 13, y: y + 13, class: "sub"}), {textContent: cut(v, 27)})); };
  const curve = (x1, y1, x2, y2) => `M${x1} ${y1}C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}`;
  const cap = (x, t) => Object.assign(sv("text", {x, y: 24, class: "cap", "text-anchor": "middle"}), {textContent: translate(t)});
  const svg = sv("svg", {viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": t(`Drawing of ${plural(rs.length, "rule")}. The rule list below says the same in words.`)},
    cap(NW / 2 + 10, "From"), cap(W - NW / 2 - 10, "To"),
    sv("path", {class: "gate-rim", d: `M${GX - 14} ${H}V${70}C${GX - 14} ${18} ${GX + 40} 0 500 0S${GX + GW + 14} ${18} ${GX + GW + 14} 70V${H}Z`}),
    sv("path", {class: "gate-body", d: `M${GX - 5} ${H}V${72}C${GX - 5} ${27} ${GX + 45} 9 500 9S${GX + GW + 5} ${27} ${GX + GW + 5} 72V${H}Z`}));
  const plaque = (y, label) => sv("g", {class: "plaque"}, sv("rect", {x: GX + 8, y: y - 13, width: GW - 16, height: 26, rx: 6}),
    Object.assign(sv("text", {x: 500, y: y + 4.5, "text-anchor": "middle"}), {textContent: cut(label, 25)}));
  const geo = {};
  rs.forEach((r, i) => {
    const y = yR(i), g = sv("g", {class: `r ${r.action === "allow" ? "allow" : "deny"} ${isDead(r) ? "dead" : ""}`, "data-id": r.id}, sv("title", {}, `${r.id}: ${r.action === "allow" ? "allow" : "block"} ${side(r, "src").join(", ")} to ${side(r, "dst").join(", ")}, ${service(r)}`));
    side(r, "src").forEach(s => { const k = S.indexOf(s); if (k >= 0) g.append(sv("path", {class: "wire", d: curve(NW + 10, yS(k), GX + 8, y)})); });
    if (r.action === "allow") side(r, "dst").forEach(d => { const k = D.indexOf(d); if (k >= 0) g.append(sv("path", {class: "wire", d: curve(GX + GW - 8, y, W - NW - 10, yD(k))})); });
    else g.append(sv("path", {class: "wire mark", d: `M${GX + GW + 22} ${y - 6}l12 12m0-12l-12 12`}));
    g.append(plaque(y, `${r.id}  ${service(r)}`)); if (!r.from) g.addEventListener("click", () => ruleDialog(r));
    g.addEventListener("mouseenter", () => focusRule(r.id)); g.addEventListener("mouseleave", () => focusRule(null));
    svg.append(g); geo[r.id] = y;
  });
  const yd = yR(rs.length), dv = (M().settings.default || {}).value;
  svg.append(sv("g", {class: "g-default", "data-id": "default"}, plaque(yd, t(more > 0 ? `${more} more rules, then the default` : `everything else: ${dv === "allow" ? "allow" : "block"}`))));
  S.forEach((n, i) => svg.append(node(n, 10, yS(i)))); D.forEach((n, i) => svg.append(node(n, W - NW - 10, yD(i))));
  box.classList.remove("focus"); box.replaceChildren(svg); box.geo = {geo, yd, S, D, yS, yD, GX, GW, NW, W, H};
}
function focusRule(id) {
  for (const b of [$("scene"), $("scene-test")]) { b.classList.toggle("focus", id !== null); b.querySelectorAll("[data-id]").forEach(g => g.classList.toggle("on", g.dataset.id === id)); }
}
function sendPacket(box, res) {           // the packet stops at every rule it is compared with, then passes or is turned back
  const g = box.geo; if (!g) return; const svg = box.firstElementChild, rs = M().rules.slice(0, MAX_DRAWN);
  const stops = []; let done = false;
  for (const r of rs) { if (done) break; stops.push(g.geo[r.id]); done = r.id === res.rule; }
  if (!done) stops.push(g.yd);
  const rule = rs.find(r => r.id === res.rule), from = rule ? g.S.findIndex(s => side(rule, "src").includes(s)) : -1, to = rule ? g.D.findIndex(d => side(rule, "dst").includes(d)) : -1;
  const y0 = from >= 0 ? g.yS(from) : g.H - 26, yEnd = stops[stops.length - 1];
  const pts = [[g.NW + 14, y0], ...stops.map(y => [g.GX - 4, y])];
  if (res.allowed) pts.push([g.GX + g.GW + 4, yEnd], [g.W - g.NW - 14, to >= 0 ? g.yD(to) : yEnd]); else pts.push([g.GX - 60, yEnd]);
  const dot = sv("circle", {class: "packet", r: 9, cx: pts[0][0], cy: pts[0][1]}); svg.append(dot); focusRule(null); cancelAnimationFrame(sendPacket.f);
  const place = ([x, y]) => { dot.setAttribute("cx", x); dot.setAttribute("cy", y); };
  const end = () => { place(pts[pts.length - 1]); focusRule(res.rule); };
  if (REDUCED) return end();
  const leg = (i) => i === 0 || i >= stops.length ? 520 : Math.max(140, 1500 / stops.length); let i = 0, t0 = performance.now();
  const tick = (now) => { const p = Math.min(1, (now - t0) / leg(i)), k = p < .5 ? 2 * p * p : 1 - (2 - 2 * p) ** 2 / 2, a = pts[i], b = pts[i + 1];
    place([a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k]); if (p === 1) { i++; t0 = now; } if (i < pts.length - 1) sendPacket.f = requestAnimationFrame(tick); else end(); };
  sendPacket.f = requestAnimationFrame(tick);
}

// ---- other sections ------------------------------------------------------------------------------------------------------
function drawAccess() {
  const a = last.access, box = $("access-box");
  if (!last.ok) return box.replaceChildren(el("div", {class: "status bad"}, "Fix the errors on the Rules page first."));
  if (!a) return box.replaceChildren(el("div", {class: "status idle"}, "This policy is too large for the table. Use Test a connection instead."));
  if (!a.sources.length) return box.replaceChildren(el("div", {class: "status idle"}, "Add a rule first. Until then the default action decides everything."));
  box.replaceChildren(el("div", {class: "tablewrap"}, el("table", {class: "access"},
    el("thead", {}, el("tr", {}, el("th", {}, "From \\ To"), ...a.destinations.map(d => el("th", {}, word(d))))),
    el("tbody", {}, ...a.sources.map((s, i) => el("tr", {}, el("th", {}, word(s)), ...a.cells[i].map(c => el("td", {class: c.length ? "yes" : ""},
      ...(c.length ? c.map(x => el("span", {class: "svc " + x.scope, title: x.scope === "all" ? "Allowed for every address in this row and column" : "Allowed only for some of the addresses, or only at some hours"},
        x.proto === "icmp" ? (x.service === "echo-request" ? "ping" : "icmp " + x.service) : x.proto === "all" ? "everything" : noPort(x.proto) ? x.proto.toUpperCase() : `${x.service === "any" ? "any port" : x.service} ${x.proto}`)) : [el("span", {class: "none"}, "Blocked")])))))))),
    el("p", {class: "legend"}, el("span", {class: "svc all"}, "solid"), " every address may use it. ", el("span", {class: "svc some"}, "dashed"), " only some of the addresses may, for example because another rule blocks part of the network, or because it only works at some hours.", a.truncated ? " Large policy: only the first rows and columns are shown." : ""));
}
function drawFile() {
  if (!last.ok) { $("map").replaceChildren(el("div", {class: "status bad"}, "There is no file yet: the policy has errors. Fix them on the Rules page.")); $("full").hidden = true; return; }
  $("full").hidden = false; $("nft").textContent = last.nft;
  $("map").replaceChildren(el("div", {class: "tablewrap maptable"}, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Rule"), el("th", {}, "What you wrote"), el("th", {}, "What Linux gets"))),
    el("tbody", {}, ...last.mapping.map(m => el("tr", {}, el("td", {}, el("b", {}, m.rule_id)), el("td", {}, el("code", {}, m.policy || "")), el("td", {}, el("code", {}, m.nft))))))), el("p", {}, "\u00a0"));
}
const one = (n, far) => { if (/^(\d|.*:)/.test(n) && n.includes("-")) return n.split("-")[0]; if (zoneNamed(n)) return far ? "198.51.100.20" : "192.0.2.15"; const v = (M().nets.find(x => x.name === n) || {values: [n]}).values[0]; if (/-/.test(v)) return v.split("-")[0]; const nested = M().nets.find(x => x.name === v); if (nested && nested.name !== n) return one(v, far); if (n === "any") return "198.51.100.7"; if (n === "self") return "192.0.2.10";
  if (!v.includes("/") || v.includes(":")) return v.replace(/::\/\d+$/, "::15").split("/")[0]; const p = v.split("/")[0].split("."), bits = +v.split("/")[1]; if (bits < 31) p[3] = String(+p[3] + (bits <= 27 ? 15 : 1)); return p.join("."); };
const portOf = (r) => { const n = r.ports[0]; if (!n || n === "any") return "80"; return ((M().ports.find(x => x.name === n) || {values: [n]}).values[0]).split("-")[0]; };
function drawTries() {
  const rs = M().rules.filter(r => !r.src_not && !r.dst_not).slice(0, 6);
  $("tries").replaceChildren(...(rs.length ? [t("Try one: "), ...rs.map(r => el("button", {type: "button", onclick: () => {
    $("q-src").value = one(r.src[0]); $("q-dst").value = one(r.dst[0], true); $("q-in").value = zoneOf(r, "src"); $("q-out").value = zoneOf(r, "dst"); $("q-proto").value = r.proto === "all" ? "tcp" : r.proto; protoChange(); if (r.proto !== "icmp") $("q-port").value = portOf(r); ask(); }}, r.id))] : []));
  $("addr-list").replaceChildren(...M().nets.map(n => el("option", {value: one(n.name)}, n.name)));
}
function protoChange() { const p = $("q-proto").value; $("q-port-l").hidden = p === "icmp" || noPort(p); }
async function ask() {
  const proto = $("q-proto").value, port = $("q-port").value.trim(), svc = M().ports.find(p => p.name === port);
  const res = await api("/api/explain", {text, in: hasIn() ? $("q-in").value : "", out: hasOut() ? $("q-out").value : "", at: $("q-at-l").hidden ? "" : $("q-at").value, src: $("q-src").value, dst: $("q-dst").value, proto, port: proto === "icmp" ? "echo-request" : svc ? svc.values[0].split("-")[0] : port});
  if (!res.ok) { $("verdict").replaceChildren(el("div", {class: "status bad"}, res.summary, el("br"))); $("steps").replaceChildren(); return; }
  const by = res.rule === "default" ? "No rule fits, so the default action decides." : `Rule ${res.rule} is the first one that fits.`;
  $("verdict").replaceChildren(el("div", {class: "verdict " + (res.allowed ? "ok" : "no")}, res.allowed ? "Allowed" : res.told ? "Refused" : "Blocked", el("small", {}, by,
    res.told && " The sender is told at once.", ...res.limits.map(x => " " + t("Only up to a limit:") + " " + t(limitSays(x)) + "."), res.at && ` Checked for ${res.at}.`,
    res.forwarded_by && ` Port forward ${res.forwarded_by} first sent it to ${res.packet.dst}, port ${res.packet.port}.`,
    res.source_nat && (res.source_nat.to ? ` ${res.source_nat.id} then changes the sender's address to ${res.source_nat.to}.` : ` ${res.source_nat.id} then hides the sender behind the gateway's own address.`))));
  const steps = res.steps.map(s => el("li", {class: "step " + s.result}, el("b", {}, s.rule_id),
    s.result === "match" ? `Fits. ${s.action === "allow" ? "Allowed" : s.action === "reject" ? "Refused" : "Blocked"} here, and the gate stops reading.` : s.result === "unreached" ? `Would also fit, but ${s.decided_by} already decided.` : `Doesn't fit: ${s.reasons.map(t).join(dict ? "، " : "; ")}.`));
  if (res.rule === "default") steps.push(el("li", {class: "step match"}, el("b", {}, t("Everything else")), `The default action applies: ${res.allowed ? "allowed" : "blocked"}.`));
  $("steps").replaceChildren(...steps); drawScene($("scene-test")); sendPacket($("scene-test"), res);
}
async function compare(old) {
  const res = await api("/api/diff", {old, new: text}), box = $("diff");
  if (!res.ok) return box.replaceChildren(el("div", {class: "status bad"}, res.summary));
  box.replaceChildren(el("div", {class: "status " + (res.changes.length ? "warn" : "ok")}, res.summary), ...res.changes.map(c => {
    const kind = c.kind === "option" ? "option" : c.kind === "nat" ? "nat" : c.kind === "rule" ? "same" : c.text.startsWith("Now allowed") ? "allow" : "deny";
    return el("div", {class: "change"}, el("span", {class: "badge " + (kind === "option" ? "nat" : kind)}, {option: "Setting", nat: "Translation", same: "Same result", allow: "Now allowed", deny: "Now blocked"}[kind]), el("span", {}, c.kind === "nat" || c.kind === "option" ? c.text : c.text.replace(/^[^:]+: /, ""))); }));
}

// ---- text editor ------------------------------------------------------------------------------------------------------------
const TOK = /(#.*$)|("[^"]*")|\b(allow)\b|\b(deny|reject)\b|^(\s*)(policy|direction|default|stateful|family|log_default|log_group|log_limit|timezone|antispoof|clamp_mss|include|net|port|zone|time|rule|masquerade|snat|dnat)\b|\b(from|to|not|port|type|log|expires|during|limit|burst|each|connections|tcp|udp|icmp|sctp|esp|ah|gre|igmp|ospf|vrrp|all|any|self|out|in)\b|(\b\d[\w.:\/-]*)/gm;
function paint() {
  const out = document.createDocumentFragment(), span = (c, t) => el("span", {class: c}, raw(t)); let at = 0;
  for (const m of text.matchAll(TOK)) { out.append(text.slice(at, m.index)); at = m.index + m[0].length;
    out.append(span(m[1] ? "t-com" : m[3] ? "t-allow" : m[4] ? "t-deny" : m[6] || m[7] ? "t-kw" : "t-num", m[0])); }
  out.append(text.slice(at) + "\n"); $("hl").replaceChildren(out);
  const bad = new Set(last ? last.errors.map(d => d.line) : []), warn = new Set(last ? last.warnings.map(d => d.line) : []);
  $("gutter").replaceChildren(...lines().map((_, i) => el("div", {class: bad.has(i + 1) ? "bad" : warn.has(i + 1) ? "warn" : ""}, String(i + 1))), el("div", {}, "\u00a0")); syncScroll();
}
function syncScroll() { const t = $("policy"); $("hl").scrollTop = $("gutter").scrollTop = t.scrollTop; $("hl").scrollLeft = t.scrollLeft; }
function mode(m) { const tx = m === "text"; $("textmode").hidden = !tx; $("cards").hidden = tx; $("m-text").setAttribute("aria-pressed", tx); $("m-cards").setAttribute("aria-pressed", !tx); if (tx) paint(); }

// ---- dialogs ---------------------------------------------------------------------------------------------------------------------
const split = (v) => v.split(/[\s,]+/).filter(Boolean);
function chips(box, input, names) {
  const draw = () => { const cur = split(input.value); $(box).replaceChildren(...names().map(n => el("button", {type: "button", class: cur.includes(n) ? "sel" : "", onclick: () => {
    let c = split(input.value); if (n === "any") c = c.includes("any") ? [] : ["any"]; else { c = c.filter(x => x !== "any"); c = c.includes(n) ? c.filter(x => x !== n) : [...c, n]; }
    input.value = c.join(", "); input.dispatchEvent(new Event("input")); }}, n))); };
  input.oninput = () => { draw(); say(); }; draw();
}
let editing = null;
// zones: every list that offers them is hidden until the policy has one
const zoneOf = (r, k) => (r[k + "_in"][0] || (zoneNamed(r[k][0]) ? r[k][0] : "other"));
function drawZoneLists() {
  const zs = M().zones.map(z => z.name); document.querySelectorAll(".zoned").forEach(e => { e.hidden = !zs.length; });
  $("q-out-l").hidden = $("fr-out-l").hidden = !hasOut(); $("q-in-l").hidden = $("fr-in-l").hidden = !hasIn(); $("q-at-l").hidden = !M().rules.some(r => r.during);
  for (const id of ["q-in", "q-out"]) { const was = $(id).value; $(id).replaceChildren(...zs.map(z => el("option", {value: z}, z)), el("option", {value: "other"}, t("somewhere else"))); if (zs.includes(was) || was === "other") $(id).value = was; }
  $("if-list").replaceChildren(...M().zones.flatMap(z => [z.name, ...z.values]).map(n => el("option", {value: n})));
  $("net-list").replaceChildren(...M().nets.map(n => el("option", {value: n.name}, n.values.join(", "))));
}
function pickZone(id, chosen) {          // a rule can name several zones; that list is offered as one more choice
  const v = chosen.join(", "), zs = M().zones.map(z => z.name);
  $(id).replaceChildren(el("option", {value: ""}, t("any zone")), ...[...new Set([...zs, ...(v ? [v] : [])])].map(z => el("option", {value: z}, z))); $(id).value = v;
}
const knownPorts = () => [...new Set(["any", ...M().ports.map(p => p.name), ...["https", "http", "dns", "ssh", "ntp"].filter(n => !M().ports.some(p => p.name === n))])];
function ruleDialog(r) {
  editing = r; const ends = (k) => !r ? [[], []] : r[k].every(zoneNamed) ? [["any"], r[k]] : [r[k], r[k + "_in"]], [src, src_in] = ends("src"), [dst, dst_in] = ends("dst");
  const nets = () => ["any", ...M().nets.map(n => n.name)], srcs = () => isOutput() ? ["self"] : nets(), dsts = () => isInput() ? ["self"] : nets();
  $("fr-title").textContent = t(r ? `Edit ${r.id}` : "Add rule"); $("fr-ok").textContent = t(r ? "Save rule" : "Add rule");
  document.querySelector(`#f-rule input[value=${r && ["deny", "reject"].includes(r.action) ? r.action : "allow"}]`).checked = true;
  pickZone("fr-in", src_in); pickZone("fr-out", dst_in); $("fr-src").value = r ? src.join(", ") : isOutput() ? "self" : ""; $("fr-dst").value = r ? dst.join(", ") : isInput() ? "self" : ""; $("fr-proto").value = r ? r.proto : "tcp"; $("fr-port").value = r ? r.ports.join(", ") : "";
  const nums = M().rules.map(x => /^R(\d+)$/.exec(x.id)).filter(Boolean).map(m => +m[1]), step = nums.length && nums.every(n => n % 10 === 0) ? 10 : 1;
  $("fr-id").value = r ? r.id : "R" + ((nums.length ? Math.max(...nums) : 0) + step); $("fr-exp").value = r && r.expires || ""; $("fr-log").checked = !!(r && r.log); $("fr-src-not").checked = !!(r && r.src_not); $("fr-dst-not").checked = !!(r && r.dst_not); $("fr-src-not-l").hidden = isOutput(); $("fr-dst-not-l").hidden = isInput();
  $("fr-during").replaceChildren(el("option", {value: ""}, t("any time")), ...M().times.map(x => el("option", {value: x.name}, x.name))); $("fr-during").value = r && r.during || "";
  const lim = (k) => r && r.limits.find(x => x.kind === k), rate = lim("limit"), open = lim("connections"); $("fr-limit").value = rate ? rate.value : ""; $("fr-conn").value = open ? open.value : ""; $("fr-each").checked = r && r.limits.length ? r.limits.every(x => x.each) : true;
  document.querySelector("#d-rule details").open = !!(r && (r.during || r.limits.length || r.expires || r.log));   // options in use are not hidden
  $("fr-top").checked = false; $("fr-top-l").hidden = !!r; $("fr-err").textContent = "";
  chips("fr-src-c", $("fr-src"), srcs); chips("fr-dst-c", $("fr-dst"), dsts); chips("fr-port-c", $("fr-port"), () => noPort($("fr-proto").value) ? [] : $("fr-proto").value === "icmp" ? ["any", "echo-request", "echo-reply", "destination-unreachable", "time-exceeded"] : knownPorts());
  $("d-rule").returnValue = ""; $("d-rule").showModal(); say();
}
// `any` in a zone is written as just the zone: `from lan`, not `from any in lan`
function ending(names, zone) { const a = split($(names).value), z = $(zone).closest("label").hidden ? "" : $(zone).value; return !z ? a : !a.length || a.join() === "any" ? split(z) : [a.join(", ") + " in " + z]; }
const formLimits = () => {                // a limit written with its own burst, or only for some of the two, keeps that when it is not touched
  if ($("fr-limits").hidden) return []; const old = (k) => editing && editing.limits.find(x => x.kind === k), all = editing && editing.limits.length ? editing.limits.every(x => x.each) : true, each = (o) => o && $("fr-each").checked === all ? o.each : $("fr-each").checked;
  return [["limit", $("fr-limit").value], ["connections", $("fr-conn").value]].filter(x => x[1].trim()).map(([kind, v]) => ({kind, value: v.replace(/\s+/g, ""), burst: kind === "limit" && old(kind) ? old(kind).burst : null, each: each(old(kind))})); };
const formRule = () => ({during: $("fr-during").value, limits: formLimits(), src_not: $("fr-src-not").checked && !isOutput(), dst_not: $("fr-dst-not").checked && !isInput(), action: document.querySelector("#f-rule input[name=act]:checked").value, src: ending("fr-src", "fr-in"), dst: ending("fr-dst", "fr-out"), proto: $("fr-proto").value, ports: split($("fr-port").value), id: $("fr-id").value.trim(), log: $("fr-log").checked, expires: $("fr-exp").value});
function say() {
  const act = document.querySelector("#f-rule input[name=act]:checked").value, bare = noPort($("fr-proto").value); $("fr-limits").hidden = act !== "allow"; $("fr-port-l").hidden = $("fr-port-c").hidden = bare;
  $("fr-act-hint").textContent = t(act === "reject" ? "Refuse answers at once that the connection is not allowed. Good for your own people." : act === "deny" ? "Block stays silent. Good for strangers." : ""); $("fr-act-hint").hidden = act === "allow";
  const f = formRule(), but = (no, a) => (no ? t("everyone except") + " " : "") + a; $("fr-what").textContent = t(f.proto === "icmp" ? "Message type" : "Service or port");
  $("fr-say").textContent = t(f.src.length && f.dst.length && (bare || f.ports.length) ? `${f.action === "allow" ? "Allow" : f.action === "reject" ? "Refuse" : "Block"} ${but(f.src_not, f.src.map(word).join(" and "))} to reach ${but(f.dst_not, f.dst.map(word).join(" and "))} using ${service(f)}.` : "Choose who, where to, and which service.");
}
async function saveRule(e) {
  e.preventDefault(); await settled(); editing = again(M().rules, editing); const f = formRule(), err = (m) => { $("fr-err").textContent = t(m); };
  if (!f.src.length || !f.dst.length || (!noPort(f.proto) && !f.ports.length)) return err("Fill in From, To and the service.");
  if (!/^[A-Za-z][\w.-]{0,31}$/.test(f.id)) return err("The rule name starts with a letter and has no spaces.");
  if (M().rules.some(r => r.id === f.id && (!editing || r.line !== editing.line))) return err(`There is already a rule called ${f.id}.`);
  if (f.limits.some(x => x.kind === "limit" ? !/^\d+\/(second|minute|hour|day)$/.test(x.value) : !/^\d+$/.test(x.value))) return err("A limit looks like 10/minute, and the number of open connections is a plain number.");
  let l = lines(), row = `rule ${f.id} ${f.action} ${f.proto} from ${f.src_not ? "not " : ""}${f.src.join(", ")} to ${f.dst_not ? "not " : ""}${f.dst.join(", ")}${noPort(f.proto) ? "" : f.proto === "icmp" ? " type " + f.ports.join(", ") : " port " + f.ports.join(", ")}${f.during ? " during " + f.during : ""}${f.limits.map(x => ` ${x.kind} ${x.value}${x.burst ? " burst " + x.burst : ""}${x.each ? " each" : ""}`).join("")}${f.log ? " log" : ""}${f.expires ? " expires " + f.expires : ""}`;
  if (editing) l[editing.line - 1] = row + comment(l[editing.line - 1]);
  else if ($("fr-top").checked && M().rules.length) l.splice(M().rules[0].line - 1, 0, row); else l = insertAt(l, "rule", row);
  if (!noPort(f.proto) && f.proto !== "icmp") for (const p of f.ports) { const s = meta.services.find(x => x.name === p); if (s && !M().ports.some(x => x.name === p)) l = insertAt(l, "port", s.definition); }
  moveRule.flash = f.id; $("d-rule").close("ok"); setText(l.join("\n"), editing ? `Saved ${f.id}` : `Added ${f.id}`);
}
// ---- settings: one line each, written after `default`
const localZone = () => { const m = -new Date().getTimezoneOffset(), a = Math.abs(m); return `utc${m < 0 ? "-" : "+"}${Math.floor(a / 60)}${a % 60 ? ":" + String(a % 60).padStart(2, "0") : ""}`; };
function withSetting(l, key, value) {
  const s = M().settings[key], d = M().settings.stateful || M().settings.default;
  if (s && !value) l.splice(s.line - 1, 1); else if (s) l[s.line - 1] = `${key} ${value}` + comment(l[s.line - 1]); else if (value) l.splice(d && !d.from ? d.line : 1, 0, `${key} ${value}`);
  return l;
}
function drawSettings() {
  const v = (k) => (M().settings[k] || {}).value || "", dir = $("s-direction");
  dir.replaceChildren(...[["forward", "What passes through this machine"], ["input", "This machine itself"], ["output", "What this machine opens"]].map(([x, s]) => el("option", {value: x}, t(s)))); dir.value = v("direction");
  for (const k of ["antispoof", "log_default", "clamp_mss"]) $("s-" + k).checked = v(k) === "yes";
  for (const k of ["log_limit", "timezone"]) $("s-" + k).value = v(k);
  $("s-clamp_mss").parentElement.hidden = isInput() || isOutput(); $("s-antispoof").parentElement.hidden = isOutput();
  for (const k of ["direction", "antispoof", "log_default", "clamp_mss", "log_limit", "timezone"]) $("s-" + k).disabled = !!(M().settings[k] || {}).from;
}
for (const k of ["direction", "antispoof", "log_default", "clamp_mss", "log_limit", "timezone"]) $("s-" + k).addEventListener("change", async (e) => {
  const v = e.target.type === "checkbox" ? (e.target.checked ? "yes" : "") : e.target.value.trim();
  await settled();
  setText(withSetting(lines(), k, v).join("\n"), "Setting changed"); });
let naming = null;
function nameDialog(kind, n) {
  naming = {kind, n}; const net = kind === "net", zone = kind === "zone", time = kind === "time"; $("fn-title").textContent = t(n ? `Edit ${n.name}` : net ? "Add network" : zone ? "Add zone" : time ? "Add hours" : "Add service"); $("fn-what").textContent = t(net ? "Addresses" : zone ? "Network cards (interfaces)" : time ? "Days and hours" : "Port numbers");
  $("fn-hint").textContent = t(net ? "One address (10.20.0.15) a range (10.20.0.5-10.20.0.9), a whole network (10.20.0.0/24), or a name defined above. Separate several with commas." : zone ? "The names Linux gives the network cards of this part, such as eth1 or wlan0. The command `ip link` lists them." : time ? "Days, then hours: mon-fri 08:00-18:00. Separate several with commas. 22:00-06:00 runs into the next morning, and daily means every day." : "One port (443) or a range (8000-8100). Separate several with commas.");
  $("fn-name").value = n ? n.name : ""; $("fn-values").value = n ? n.values.join(", ") : ""; $("fn-err").textContent = "";
  $("fn-known").replaceChildren(...(net || zone || time || n ? [] : meta.services.filter(s => !M().ports.some(p => p.name === s.name)).map(s => el("button", {type: "button", title: s.description, onclick: () => { $("fn-name").value = s.name; $("fn-values").value = s.ports; }}, s.name))));
  $("d-name").showModal(); $("fn-name").focus();
}
async function saveName(e) {
  e.preventDefault(); await settled(); const kind = naming.kind, n = again(M()[kind + "s"], naming.n), name = $("fn-name").value.trim(), vals = kind === "time" ? $("fn-values").value.split(",").map(x => x.trim().replace(/\s+/g, " ")).filter(Boolean) : split($("fn-values").value), err = (m) => { $("fn-err").textContent = t(m); };
  if (!/^[a-z][a-z0-9_]{0,39}$/.test(name)) return err("Use small letters, digits and _ only, starting with a letter.");
  if (!vals.length) return err(kind === "net" ? "Write at least one address." : kind === "zone" ? "Write at least one network card." : kind === "time" ? "Write the days and the hours." : "Write at least one port.");
  if (kind === "zone" && vals.some(v => !/^[\w.@:+-]{1,15}$/.test(v))) return err("A network card name looks like eth0 or wlan0.");
  if (kind === "time" && vals.some(v => !/^[a-z]{3,5}(-[a-z]{3})? \d\d:\d\d-\d\d:\d\d$/.test(v))) return err("Hours look like mon-fri 08:00-18:00.");
  const known = (v) => M()[kind + "s"].some(x => x.name === v && x.name !== name);
  if ((kind === "net" || kind === "port") && vals.some(v => !known(v) && (kind === "net" ? !/^([0-9a-fA-F.:]+(\/\d{1,3}|-[0-9a-fA-F.:]+)?|file:\S+)$/.test(v) : !/^\d+(-\d+)?$/.test(v)))) return err(kind === "net" ? "An address looks like 10.20.0.15 or 10.20.0.0/24." : "A port looks like 443 or 8000-8100.");
  if ([...M().nets, ...M().ports, ...M().zones, ...M().times].some(x => x.name === name && !(n && x.line === n.line))) return err(`The name ${name} is already used.`);
  let l = lines(); const row = `${kind} ${name} = ${vals.join(", ")}`;
  if (n) { l[n.line - 1] = row + comment(l[n.line - 1]);
    if (n.name !== name) l = l.map(x => /^\s*(net|port)\s/.test(x) ? x.replace(/^([^#]*?=)([^#]*)/, (_, a, b) => a + b.replace(new RegExp(`(?<![\\w.:/-])${n.name}(?![\\w.:/-])`, "g"), name)) : /^\s*(rule|masquerade|snat|dnat)\s/.test(x) ? x.replace(/^([^#]*?\s(?:from|to)\s)([^#]*)/, (_, a, b) => a + b.replace(new RegExp(`(?<![\\w.-])${n.name}(?![\\w.-])`, "g"), name)) : x);
  } else l = insertAt(l, kind, row);
  if (kind === "time" && !M().settings.timezone) l = withSetting(l, "timezone", localZone());
  $("d-name").close("ok"); setText(l.join("\n"), n ? `Saved ${name}` : `Added ${name}`);
}
// ---- address translation (NAT) ---------------------------------------------------------------------------------------------------
const natSays = (n) => n.kind === "masquerade" ? `${n.src} leaves through ${n.oif} with the gateway's own address` : n.kind === "snat" ? `${n.src} leaves through ${n.oif} with the address ${n.to}` :
  `${n.proto.toUpperCase()} port ${n.ports} of ${n.pub} goes to ${n.to}, ${n.to_port ? "port " + n.to_port : "same port"}`;
const NAT = {masquerade: ["Share the gateway's address", "Many machines go out with the gateway's own address. The usual choice for internet access."],
             snat: ["Use a fixed address", "Like sharing, but with an address you choose. For a partner who only accepts one known address."],
             dnat: ["Open a public port", "Connections to a public address and port are sent to one machine inside. A rule must also allow them, written with the inside address."]};
let translating = null;
function natKind() { const k = $("ft-kind").value; $("ft-hint").textContent = t(NAT[k][1]); const show = (c, on) => document.querySelectorAll(c).forEach(e => { e.hidden = !on; }); show(".ft-out", k !== "dnat"); show(".ft-snat", k === "snat"); show(".ft-in", k === "dnat"); }
function natDialog(n) {
  translating = n || null; $("ft-title").textContent = t(n ? `Edit ${n.id}` : "Add address translation"); $("ft-err").textContent = "";
  for (const o of $("ft-kind").options) o.textContent = t(NAT[o.value][0]);
  const v = n || {kind: "masquerade", proto: "tcp"}, dn = v.kind === "dnat"; $("ft-kind").value = v.kind; $("ft-proto").value = v.proto || "tcp";
  for (const [id, x] of [["ft-src", v.src], ["ft-oif", v.oif], ["ft-new", dn ? "" : v.to], ["ft-pub", v.pub], ["ft-ports", v.ports], ["ft-to", dn ? v.to : ""], ["ft-toport", v.to_port], ["ft-iif", v.iif]]) $(id).value = x || "";
  natKind(); $("d-nat").showModal();
}
async function saveNat(e) {
  e.preventDefault(); await settled(); translating = again(M().nat, translating); const k = $("ft-kind").value, v = (id) => $(id).value.trim(), dn = k === "dnat", err = (m) => { $("ft-err").textContent = t(m); };
  if ((dn ? ["ft-pub", "ft-ports", "ft-to"] : k === "snat" ? ["ft-src", "ft-oif", "ft-new"] : ["ft-src", "ft-oif"]).some(id => !v(id))) return err("Fill in the empty boxes.");
  const ids = new Set([...M().rules, ...M().nat].map(x => x.id)); let i = 1; while (ids.has("N" + i)) i++;
  const id = translating ? translating.id : "N" + i, row = `${k} ${id} ` + (dn ? `${v("ft-proto")} to ${v("ft-pub")} port ${split(v("ft-ports")).join(", ")}${v("ft-iif") ? " in " + v("ft-iif") : ""} -> ${v("ft-to")}${v("ft-toport") ? " port " + v("ft-toport") : ""}` :
    `from ${v("ft-src")} out ${v("ft-oif")}${k === "snat" ? " to " + v("ft-new") : ""}`);
  const l = lines(); if (translating) l[translating.line - 1] = row + comment(l[translating.line - 1]); else { while (l.length && !l[l.length - 1].trim()) l.pop(); l.push(...(M().nat.length ? [] : [""]), row, ""); }
  $("d-nat").close("ok"); setText(l.join("\n"), translating ? `Saved ${id}` : `Added ${id}`);
}
function save(name, body) { const a = el("a", {href: URL.createObjectURL(new Blob([body], {type: "text/plain"})), download: name}); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }
const docName = () => (M().settings.name || {}).value || "policy";
function pick(btn, input, then) { $(btn).onclick = () => $(input).click(); $(input).onchange = async () => { const f = $(input).files[0]; $(input).value = ""; if (f) then((await f.text()).replace(/\r\n?/g, "\n"), f.name); }; }

// ---- wiring -------------------------------------------------------------------------------------------------------------------------
function route() { const v = (location.hash || "#rules").slice(1), ok = $("v-" + v) ? v : "rules";
  document.querySelectorAll(".view").forEach(s => { s.hidden = s.id !== "v-" + ok; }); document.querySelectorAll(".rail a").forEach(a => a.getAttribute("href") === "#" + ok ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")); document.querySelector("main").scrollTop = 0; }
addEventListener("hashchange", route);
$("policy").addEventListener("input", () => { const v = $("policy").value; clearTimeout(timer); const before = text; text = v; paint(); text = before; timer = setTimeout(() => { timer = 0; setText(v, "", true); }, 250); });
$("policy").addEventListener("blur", () => { if (timer) { clearTimeout(timer); timer = 0; setText($("policy").value, "", true); } });
$("policy").addEventListener("scroll", syncScroll);
$("undo").onclick = undo; $("redo").onclick = redo; $("toast").lastElementChild.onclick = undo;
addEventListener("storage", (e) => {    // the page is open twice: both tabs show the same policy, so neither overwrites the other
  if (e.key !== "policy" || e.newValue === null || e.newValue === text) return;
  clearTimeout(timer); timer = 0; document.querySelectorAll("dialog[open]").forEach(d => d.close()); setText(e.newValue, "Updated from the other tab", true);
});
addEventListener("keydown", (e) => { if (!(e.ctrlKey || e.metaKey) || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName) || document.querySelector("dialog[open]")) return; const k = e.key.toLowerCase(); if (k === "z") { e.preventDefault(); e.shiftKey ? redo() : undo(); } else if (k === "y") { e.preventDefault(); redo(); } });
$("m-cards").onclick = () => mode("cards"); $("m-text").onclick = () => mode("text"); $("pill").onclick = () => { location.hash = "#rules"; $("check").scrollIntoView({block: "nearest"}); };
$("add-rule").onclick = () => ruleDialog(null); $("add-net").onclick = () => nameDialog("net"); $("add-port").onclick = () => nameDialog("port"); $("add-zone").onclick = () => nameDialog("zone"); $("add-time").onclick = () => nameDialog("time"); $("add-nat").onclick = () => natDialog(); $("ft-kind").onchange = natKind; $("f-nat").addEventListener("submit", saveNat);
$("f-rule").addEventListener("submit", saveRule); $("f-name").addEventListener("submit", saveName); $("f-rule").addEventListener("change", (e) => { if (e.target.id === "fr-proto") { $("fr-port").value = e.target.value === "icmp" ? "echo-request" : ""; $("fr-port").dispatchEvent(new Event("input")); } say(); });
$("tester").addEventListener("submit", (e) => { e.preventDefault(); ask(); }); $("q-proto").onchange = protoChange;
document.querySelectorAll(".cancel").forEach(b => { b.onclick = () => b.closest("dialog").close(); });
$("new").onclick = () => $("d-new").showModal();
$("save").onclick = () => save(docName() + ".pol", text); $("download").onclick = $("download2").onclick = () => { if (last && last.ok) save(docName() + ".nft", last.nft); };
$("script").onclick = () => { if (last && last.ok) save(docName() + ".sh", last.script); };
$("copy").onclick = async () => { try { await navigator.clipboard.writeText(last.nft); toast("Copied", false); } catch { toast("The browser did not allow copying. Use Download nft.", false); } };
const opened = (t, n) => { base = t; setText(t, `Opened ${n}`, true); };
async function importRules(t, n) {        // the output of iptables-save becomes a policy
  const r = await api("/api/import", {text: t}); if (!r.ok) return toast(r.summary, false);
  if (r.policies.length === 1) return opened(r.policies[0].text, n);
  $("imports").replaceChildren(...r.policies.map(p => el("button", {type: "button", onclick: () => { $("d-import").close(); opened(p.text, n); }}, raw(p.chain), el("small", {}, {INPUT: "What reaches the machine itself", FORWARD: "What passes through the machine", OUTPUT: "What the machine opens"}[p.chain])))); $("d-import").showModal();
}
pick("open", "upload", (t, n) => /^\*filter\s*$/m.test(t) ? importRules(t, n) : opened(t, n)); pick("open-old", "upload-old", (t) => { $("old").value = t; compare(t); });
$("use-base").onclick = () => compare(base); $("compare-btn").onclick = () => compare($("old").value); $("mark-base").onclick = () => { base = text; toast("Starting point updated", false); compare(base); };
const theme = (t) => { document.documentElement.dataset.theme = t; store.set("theme", t); };
$("theme").onclick = () => theme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); theme(store.get("theme") || "light");
$("lang").onclick = () => { store.set("lang", store.get("lang") === "ar" ? "en" : "ar"); location.reload(); };
(async () => {
  if (store.get("lang") === "ar") {
    const ar = await api("/ar.json");
    if (ar.exact) { dict = {...ar, patterns: ar.patterns.map(([a, b]) => [new RegExp(a), b])}; document.documentElement.lang = "ar"; document.documentElement.dir = "rtl"; translatePage(); $("lang").textContent = "English"; $("lang").lang = "en"; }
  }
  document.querySelectorAll(".rail a").forEach(a => { a.title = a.textContent.trim(); });
  for (const o of document.querySelectorAll("option[value=other]:empty")) o.textContent = t("Any other protocol"); $("fr-proto").lastElementChild.textContent = t("Everything (all protocols)");
  route(); const m = await api("/api/meta"); if (m.templates) meta = m;
  $("templates").replaceChildren(...meta.templates.map(t => el("button", {type: "button", onclick: () => { $("d-new").close(); base = t.text; setText(t.text, `Started: ${t.title}`, true); }}, t.title, el("small", {}, t.about))));
  base = store.get("policy") || (meta.templates[0] || {text: ""}).text; show(base);
})();
