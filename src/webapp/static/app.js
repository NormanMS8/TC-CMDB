"use strict";
/* TC-CMDB 關聯查詢前端（無外部相依）。所有資料一律以 textContent 輸出，不使用 innerHTML。 */

const $ = (s, el = document) => el.querySelector(s);
const IP_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
let current = null;   // 目前的查詢結果

/* ---------- DOM helper ---------- */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
const fmt = n => (n == null ? "—" : Number(n).toLocaleString("zh-TW"));
const short = (s, n = 19) => (s ? String(s).slice(0, n) : "—");

/* 把文字中的 IP 變成可點選的連結 */
function linkify(text, hits) {
  const s = text == null ? "" : String(text);
  const out = [];
  let last = 0;
  for (const m of s.matchAll(IP_RE)) {
    if (m.index > last) out.push(s.slice(last, m.index));
    out.push(pivot(m[0], "ip", hits && hits.has(m[0])));
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}
function pivot(value, kind = "", hit = false) {
  return h("button", { type: "button", class: `pivot ${kind}${hit ? " hit" : ""}`, title: `查詢 ${value}`,
    onclick: e => { e.preventDefault(); go(value); } }, value);
}

/* ---------- 歷史紀錄（只是方便，失敗也沒關係） ---------- */
const HKEY = "tccmdb-lookup-history";
function loadHistory() { try { return JSON.parse(localStorage.getItem(HKEY) || "[]"); } catch { return []; } }
function saveHistory(q) {
  try {
    const list = [q, ...loadHistory().filter(x => x !== q)].slice(0, 10);
    localStorage.setItem(HKEY, JSON.stringify(list));
  } catch { /* 隱私模式等情況忽略 */ }
  renderHistory();
}
function renderHistory() {
  const box = $("#history");
  box.replaceChildren(...loadHistory().map(q => h("button", { type: "button", onclick: () => go(q) }, q)));
}

/* ---------- 查詢流程 ---------- */
function go(q, host) {
  $("#q").value = q;
  const url = new URL(location.href);
  url.searchParams.set("q", q);
  if (host) url.searchParams.set("host", host); else url.searchParams.delete("host");
  history.pushState({ q, host }, "", url);
  run(q, host);
}

async function run(q, host) {
  if (!q) return showWelcome();
  $("#welcome").hidden = true;
  $("#result").hidden = true;
  status(h("span", null, h("span", { class: "spinner" }), `查詢「${q}」中…`));
  try {
    const p = new URLSearchParams({ q });
    if (host) p.set("host", host);
    const r = await fetch(`/api/search?${p}`);
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || r.statusText);
    current = data;
    saveHistory(q);
    document.title = `${q} · TC-CMDB 關聯查詢`;
    render(data);
  } catch (e) {
    status(`查詢失敗：${e.message}`, true);
  }
}

function status(content, isError = false) {
  const el = $("#status");
  el.hidden = !content;
  el.className = "status" + (isError ? " error" : "");
  el.replaceChildren(...(content ? [content] : []));
}
function showWelcome() {
  $("#welcome").hidden = false; $("#result").hidden = true; status(null);
  document.title = "TC-CMDB 關聯查詢";
}

/* ---------- 版面 ---------- */
function render(d) {
  status(null);
  const sections = [];
  if (d.kind === "cidr") sections.push(secSubnet(d));
  else if (!d.profile) sections.push(secCandidates(d));
  else {
    if (d.ticket) sections.push(secTicket(d));
    sections.push(secOverview(d), secFindings(d));
    if (d.paths.length) sections.push(secPaths(d));
    sections.push(secCompare(d), secSoc(d), secFirewall(d), secCmdb(d), secRaw(d));
    if (d.candidates && d.candidates.length > 1) sections.push(secCandidates(d, true));
  }
  sections.push(secDeep(d));
  const content = $("#content");
  content.replaceChildren(...sections.map(s => s.el));
  $("#toc").replaceChildren(...sections.map(s =>
    h("a", { href: `#${s.el.id}` }, s.title, s.count != null ? h("span", { class: "cnt" + (s.warn ? " warn" : "") }, s.count) : null)));
  $("#result").hidden = false;
  window.scrollTo({ top: 0 });
}

function card(id, title, sub, ...body) {
  return h("section", { id, class: "card" }, h("h2", null, title, sub ? h("span", { class: "sub" }, sub) : null), ...body);
}
function table(cols, rows, opts = {}) {
  const thead = h("thead", null, h("tr", null, cols.map(c => h("th", null, c.label))));
  const limit = opts.limit || 200;
  const mk = list => list.map(r => h("tr", { class: opts.rowClass ? opts.rowClass(r) : null },
    cols.map(c => {
      const v = c.render ? c.render(r) : r[c.key];
      return h("td", { class: c.cls || null }, v instanceof Node || Array.isArray(v) ? v : (c.link === false ? (v ?? "") : linkify(v ?? "")));
    })));
  const tbody = h("tbody", null, mk(rows.slice(0, limit)));
  const wrap = h("div", { class: "tbl-wrap" }, h("table", null, thead, tbody));
  if (rows.length <= limit) return wrap;
  const btn = h("button", { class: "btn more", type: "button", onclick: () => { tbody.append(...mk(rows.slice(limit))); btn.remove(); } },
    `顯示其餘 ${rows.length - limit} 筆`);
  return h("div", null, wrap, btn);
}

/* ---------- 各段落 ---------- */
function secOverview(d) {
  const p = d.profile;
  const title = p.hostnames.length ? p.hostnames.join(" / ") : (p.ips[0] || d.query);
  const badges = [];
  if (p.public_facing) badges.push(h("span", { class: "badge high" }, "對外服務"));
  if (p.zone) badges.push(h("span", { class: "badge accent" }, p.zone));
  if (p.virtual) badges.push(h("span", { class: "badge" }, p.virtual));
  if (p.os) badges.push(h("span", { class: "badge" + (/windows/i.test(p.os) ? " med" : "") }, p.os));
  badges.push(p.registered ? h("span", { class: "badge ok" }, "已登記資產") : h("span", { class: "badge high" }, "未登記於資產清單"));
  if (p.system_category) badges.push(h("span", { class: "badge" }, `系統別 ${p.system_category}${p.tisac ? " · " + p.tisac : ""}`));

  const kv = [["用途", p.purpose], ["作業系統", p.os], ["網路區域", p.zone], ["vLAN", p.vlan], ["位置", p.site],
    ["交換器", p.switch], ["FQDN", p.fqdn], ["保管人", p.custodian], ["維護廠商", p.vendor], ["最後回報 / 上線", p.last_seen]]
    .filter(([, v]) => v).map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v)));

  const idRow = (label, list, kind) => list && list.length ?
    h("div", { class: "ids-row" }, h("span", { class: "lbl" }, label), list.map(v => pivot(v, kind))) : null;

  const copyBtn = h("button", { class: "btn", type: "button", onclick: () => copySummary(copyBtn) }, "複製摘要");
  const jsonBtn = h("button", { class: "btn", type: "button", onclick: downloadJson }, "下載 JSON");

  const kindLabel = { ip: "IP", mac: "MAC", keyword: "關鍵字", ticket: "事件單", cidr: "網段" }[d.kind] || d.kind;
  const el = h("section", { id: "s-overview", class: "card" },
    h("div", { class: "ov-head" },
      h("div", null,
        h("div", { class: "ov-meta" }, `查詢「${d.query}」· ${kindLabel} · ${d.elapsed}s`),
        h("div", { class: "ov-title" }, title)),
      h("div", { class: "ov-actions" }, copyBtn, jsonBtn)),
    h("div", { class: "badges" }, badges),
    h("dl", { class: "kv" }, kv),
    h("div", { class: "ids" },
      idRow("主機名稱", p.hostnames), idRow("IP", p.ips), idRow("MAC", p.macs),
      idRow("備援端 IP", p.related_ips), idRow("其他介面 IP", p.other_ips)),
    d.trace.length ? h("details", { class: "trace" }, h("summary", null, `關聯延伸過程（${d.trace.length} 步）`),
      h("ol", null, d.trace.map(t => h("li", null, t)))) : null);
  return { el, title: "總覽" };
}

const SEV_LABEL = { critical: "嚴重", high: "高", medium: "中", low: "低", info: "資訊" };
function secFindings(d) {
  const list = d.findings || [];
  const serious = list.filter(f => ["critical", "high", "medium"].includes(f.severity)).length;
  const body = list.length ? h("div", { class: "findings" }, list.map(f =>
    h("div", { class: `finding ${f.severity}` },
      h("div", { class: "ft" }, h("span", { class: `sev ${f.severity}` }, SEV_LABEL[f.severity] || f.severity),
        f.title, h("span", { class: "fc" }, f.category)),
      f.detail ? h("div", { class: "fd" }, linkify(f.detail)) : null)))
    : h("p", { class: "empty" }, "沒有發現問題。");
  return { el: card("s-findings", "發現與風險", "自動檢核，僅供判讀參考", body), title: "發現與風險", count: list.length, warn: serious > 0 };
}

function secPaths(d) {
  const ips = new Set(d.profile.ips);
  const node = (label, v) => h("div", { class: "node" + (v && ips.has(v) ? " cur" : "") },
    h("span", { class: "nl" }, label), v ? (/\d+\.\d+\.\d+\.\d+/.test(v) ? pivot(v, "ip") : pivot(v)) : "—");
  const chain = (site, s) => (s.public || s.vip || s.lan || s.host) ? h("div", { class: "chain" },
    h("span", { class: "site" }, site), node("Public IP", s.public), h("span", { class: "arrow" }, "→"),
    node("F5 LTM VIP", s.vip), h("span", { class: "arrow" }, "→"), node("內網 IP", s.lan),
    h("span", { class: "arrow" }, "→"), node("主機", s.host)) : null;
  const body = d.paths.map(p => h("div", { class: "path" },
    h("div", { class: "path-head" }, h("b", null, p.purpose || "（未註明用途）"),
      p.status ? h("span", { class: "badge" + (/服務/.test(p.status) ? " high" : "") }, p.status) : null),
    chain("台北", p.taipei), chain("台中", p.taichung),
    h("div", { class: "path-meta" },
      p.url ? h("span", null, "網址：", p.url.split(/\s+/).join("  ")) : null,
      p.cert_expiry ? h("span", null, `憑證到期：${short(p.cert_expiry, 10)}`) : null,
      p.note ? h("span", null, `備註：${p.note}`) : null)));
  return { el: card("s-paths", "網路路徑", "Public IP 分配表", body), title: "網路路徑", count: d.paths.length };
}

function secCompare(d) {
  const rows = d.compare || [];
  if (!rows.length) return { el: card("s-compare", "來源對照", null, h("p", { class: "empty" }, "沒有可對照的主機資料。")), title: "來源對照" };
  const srcs = [...new Set(rows.flatMap(r => Object.keys(r.values)))];
  const cols = [{ label: "欄位", key: "field", link: false, cls: "nowrap" },
    ...srcs.map(s => ({ label: s, render: r => h("div", { class: "cell-vals" },
      (r.values[s] || []).map(v => h("div", null, linkify(v)))) }))];
  const conflicts = rows.filter(r => r.conflict);
  return {
    el: card("s-compare", "來源對照", "同一欄位在各資料來源的記載；⚠ 表示矛盾",
      table(cols, rows, { rowClass: r => r.conflict ? "conflict" : null }),
      conflicts.length ? h("div", null, h("h3", null, "矛盾明細"),
        h("ul", null, conflicts.flatMap(r => r.conflict_details.map(x => h("li", null, `${r.field}：`, linkify(x)))))) : null),
    title: "來源對照", count: conflicts.length || null, warn: conflicts.length > 0,
  };
}

function socRoleBlock(r, role) {
  if (!r) return null;
  const s = r.summary;
  const blocked = r.by_action.filter(a => /block|drop|deny/i.test(a.action)).reduce((t, a) => t + a.n, 0);
  const max = Math.max(...r.by_month.map(m => m.n), 1);
  const peerLabel = role === "target" ? "攻擊來源" : "連線目標";
  return h("div", null,
    h("h3", null, role === "target" ? "被當成目標" : "本身是事件來源"),
    h("div", { class: "kpis" },
      kpi("事件筆數", fmt(s.n)), kpi("事件單", fmt(s.tickets)),
      kpi("已阻擋", fmt(blocked), s.n ? `${Math.round(blocked * 100 / s.n)}%` : ""),
      kpi("只有告警", fmt(s.n - blocked)), kpi("期間", short(s.first_time, 10), `～ ${short(s.last_time, 10)}`)),
    h("div", { class: "two" },
      h("div", null, h("h3", null, "每月事件數"), h("div", { class: "bars" }, r.by_month.map(m =>
        h("div", { class: "bar" }, h("span", null, m.month), h("div", { class: "track" },
          h("div", { class: "fill", style: `width:${(m.n * 100 / max).toFixed(1)}%` })), h("span", { class: "bv" }, fmt(m.n)))))),
      h("div", null, h("h3", null, "處置 / 等級"), table(
        [{ label: "處置", key: "action", link: false }, { label: "筆數", key: "n", cls: "num", render: x => fmt(x.n) }], r.by_action),
        h("div", { style: "height:8px" }), table(
        [{ label: "等級", key: "severity", link: false }, { label: "筆數", key: "n", cls: "num", render: x => fmt(x.n) }], r.by_severity))),
    h("h3", null, "事件類型"),
    table([{ label: "事件名稱", key: "title", link: false }, { label: "筆數", cls: "num", render: x => fmt(x.n) },
      { label: "單數", cls: "num", render: x => fmt(x.tickets) },
      { label: "已阻擋", cls: "num", render: x => h("span", { class: x.blocked < x.n ? "act-alert" : "act-block" }, `${fmt(x.blocked)} / ${fmt(x.n)}`) },
      { label: "期間", cls: "nowrap", render: x => `${short(x.first_time, 10)} ～ ${short(x.last_time, 10)}` }], r.by_title),
    h("h3", null, peerLabel),
    table([{ label: role === "target" ? "來源 IP" : "目標 IP", key: "peer" }, { label: role === "target" ? "國家" : "目標名稱", key: "extra" },
      { label: "筆數", cls: "num", render: x => fmt(x.n) }, { label: "單數", cls: "num", render: x => fmt(x.tickets) },
      { label: "期間", cls: "nowrap", render: x => `${short(x.first_time, 10)} ～ ${short(x.last_time, 10)}` }], r.by_peer),
    r.top_urls.length ? h("div", null, h("h3", null, "常見請求 URL"),
      table([{ label: "URL", render: x => h("code", { class: "clip" }, x.url) }, { label: "筆數", cls: "num", render: x => fmt(x.n) }], r.top_urls)) : null);
}
function kpi(label, value, sub) {
  return h("div", { class: "kpi" }, h("div", { class: "kl" }, label), h("div", { class: "kv2" }, value), sub ? h("div", { class: "ks" }, sub) : null);
}

function secSoc(d) {
  const s = d.soc;
  const n = (s.target ? s.target.summary.n : 0) + (s.source ? s.source.summary.n : 0);
  const parts = [socRoleBlock(s.target, "target"), socRoleBlock(s.source, "source")];
  if (s.tickets.length) parts.push(h("h3", null, `事件單（${s.tickets.length}）`), table([
    { label: "單號", key: "inc_no", link: false, cls: "nowrap mono" },
    { label: "角色", render: x => x.role.map(r => h("span", { class: "role-tag" + (r === "攻擊來源" ? " att" : "") }, r)) },
    { label: "事件名稱", key: "title", link: false },
    { label: "筆數", cls: "num", render: x => fmt(x.event_count) },
    { label: "處置", key: "actions", link: false },
    { label: "目標", render: x => linkify([x.target_hosts, x.target_ips].filter(Boolean).join(" ")) },
    { label: "攻擊來源", render: x => linkify(`${x.attacker_ips || ""}${x.attacker_countries ? " (" + x.attacker_countries + ")" : ""}`) },
    { label: "時間", cls: "nowrap", render: x => `${short(x.first_time, 16)}` },
    { label: "期別", key: "period", link: false, cls: "nowrap" }], s.tickets, { limit: 50 }));
  if (s.reports.length) parts.push(h("h3", null, `SOC 月報通報（${s.reports.length}）`), table([
    { label: "單號", key: "單號", link: false, cls: "nowrap mono" }, { label: "發佈", key: "發佈日期", link: false, cls: "nowrap" },
    { label: "風險", key: "風險等級", link: false }, { label: "通報名稱", key: "通報名稱", link: false },
    { label: "來源", render: x => linkify([x["來源主機IP"], x["來源主機名稱"], x["來源位置國家"]].filter(Boolean).join(" ")) },
    { label: "目標", render: x => linkify([x["目標主機IP"], x["目標主機名稱"]].filter(Boolean).join(" ")) },
    { label: "處置", key: "設備動作", link: false }, { label: "內容", render: x => h("div", { class: "clip", title: x["內容"] || "" }, x["內容"] || "") }],
    s.reports, { limit: 30 }));
  if (s.incidents.length) parts.push(h("h3", null, `security_incident（${s.incidents.length}）`), table([
    { label: "單號", key: "ticket_no", link: false, cls: "mono" }, { label: "風險", key: "risk_level", link: false },
    { label: "類別", key: "category", link: false }, { label: "名稱", key: "title", link: false },
    { label: "時間", key: "event_time", link: false, cls: "nowrap" }, { label: "來源", key: "source_ip" },
    { label: "目標", key: "target_ip" }, { label: "設備", key: "device_ip" }], s.incidents, { limit: 30 }));
  const has = parts.some(Boolean);
  return { el: card("s-soc", "資安事件", "SOC 事件單、事件紀錄、月報", has ? parts : h("p", { class: "empty" }, "沒有相關的 SOC 事件。")),
    title: "資安事件", count: n ? fmt(n) : (s.tickets.length || null) };
}

function secFirewall(d) {
  const ips = new Set(d.profile.ips);
  const hitSet = r => new Set(r.hits.map(x => x.member));
  const members = (list, hs) => list.map(m => h("div", null, hs.has(m) ? h("span", { class: "pivot hit" }, m) : linkify(m, ips)));
  const rows = d.firewall;
  const body = rows.length ? [table([
    { label: "規則", key: "rule_id", link: false, cls: "num" },
    { label: "名稱", key: "name", link: false },
    { label: "命中", render: r => r.roles.map(x => h("span", { class: "role-tag" + (x === "來源" ? "" : " att") }, x)) },
    { label: "區域", cls: "nowrap", render: r => `${r.src_zones.join(",")} → ${r.dst_zones.join(",")}` },
    { label: "來源", render: r => members(r.src, hitSet(r)) },
    { label: "目的", render: r => members(r.dst, hitSet(r)) },
    { label: "服務 / Port", render: r => r.ports.join(", ") },
    { label: "動作", render: r => h("span", { class: /allow/i.test(r.action) ? "act-alert" : "act-block" }, r.action || "") },
    { label: "時段", key: "time", link: false },
    { label: "說明", key: "comments", link: false }], rows),
    h("p", { class: "subtle" }, "比對方式：IP 完全相同、IP 落在網段或範圍內、或物件名稱等於主機名稱。位址群組 / 物件定義尚未匯入，無法展開。")]
    : h("p", { class: "empty" }, "防火牆規則中沒有直接提到這些 IP / 主機。");
  return { el: card("s-fw", "防火牆規則", "防火牆規則清單_中央雲", body), title: "防火牆規則", count: rows.length };
}

function kvTable(rows, skip = []) {
  if (!rows || !rows.length) return null;
  const keys = [...new Set(rows.flatMap(r => Object.keys(r)))].filter(k => !skip.includes(k));
  return table(keys.map(k => ({ label: k, key: k })), rows);
}
function secCmdb(d) {
  const c = d.cmdb, x = d.chatcmdb || {};
  const parts = [
    h("h3", null, `tccmdb CI（${c.cis.length}）`), kvTable(c.cis) || h("p", { class: "empty" }, "沒有 CI。"),
    c.aliases.length ? [h("h3", null, `別名（${c.aliases.length}）`), kvTable(c.aliases)] : null,
    c.relationships.length ? [h("h3", null, `CI 關係（${c.relationships.length}）`), kvTable(c.relationships)] : h("p", { class: "subtle" }, "tccmdb 沒有這些 CI 的關係。"),
    c.unmatched.length ? [h("h3", null, "未對應主機（unmatched_host）"), kvTable(c.unmatched)] : null,
  ];
  if (x.available === false) parts.push(h("p", { class: "subtle" }, "ChatCMDB 無法連線。"));
  else {
    parts.push(h("h3", null, `ChatCMDB CI（${(x.cis || []).length}）`), kvTable(x.cis) || h("p", { class: "empty" }, "沒有 CI。"));
    for (const [k, label] of [["servers", "Server"], ["vms", "VirtualMachine"], ["sources", "資料來源"], ["assets", "資產"],
      ["relationships", "關係"], ["syscat", "系統別"]])
      if (x[k] && x[k].length) parts.push(h("h3", null, `ChatCMDB ${label}（${x[k].length}）`), kvTable(x[k], ["CreatedAt", "UpdatedAt"]));
  }
  return { el: card("s-cmdb", "CMDB", "tccmdb 核心模型與 ChatCMDB", parts), title: "CMDB", count: c.cis.length + (x.cis || []).length };
}

function recordBox(r) {
  const entries = Object.entries(r).filter(([k]) => k !== "_matched");
  return h("div", { class: "rec" },
    r._matched ? h("div", { class: "matched" }, "命中：", r._matched.join("、")) : null,
    entries.flatMap(([k, v]) => [h("div", { class: "k" }, k), h("div", { class: "v" }, linkify(v))]));
}
function secRaw(d) {
  const total = d.sources.reduce((t, s) => t + s.rows.length, 0);
  const body = d.sources.map(s => h("details", { class: "src", dataset: { empty: s.rows.length ? "0" : "1" } },
    h("summary", null, h("span", null, s.label), h("span", { class: "cnt" }, `${s.rows.length} 筆`)),
    s.rows.length ? h("div", { class: "recs" }, s.rows.slice(0, 100).map(recordBox)) : null));
  return { el: card("s-raw", "原始紀錄", "各來源命中的完整欄位", body), title: "原始紀錄", count: total };
}

function secCandidates(d, secondary = false) {
  const list = d.candidates || [];
  const body = list.length ? table([
    { label: "主機", render: c => c.host ? h("button", { class: "pivot", type: "button", onclick: () => go(d.query, c.host) }, c.host) : "—" },
    { label: "IP", render: c => c.ips.map(ip => pivot(ip, "ip")) },
    { label: "用途", render: c => c.purpose.join("；") },
    { label: "出現在", render: c => c.sources.join("、") }], list)
    : h("p", { class: "empty" }, `找不到符合「${d.query}」的主機。可試試下方的全文掃描。`);
  const sub = secondary ? "其他也符合關鍵字的主機" : `符合「${d.query}」的主機有 ${list.length} 台，請點選要查的那一台`;
  return { el: card("s-cands", secondary ? "其他候選" : "選擇主機", sub, h("div", { class: "cands" }, body)),
    title: secondary ? "其他候選" : "選擇主機", count: list.length };
}

function secSubnet(d) {
  const s = d.subnet;
  const body = s.items.length ? table([
    { label: "IP", render: x => pivot(x.ip, "ip") },
    { label: "主機", render: x => x.hosts.map(v => pivot(v)) },
    { label: "MAC", render: x => x.macs.join(" ") },
    { label: "用途", render: x => x.purpose.join("；") },
    { label: "出現在", render: x => x.sources.join("、") }], s.items, { limit: 300 })
    : h("p", { class: "empty" }, "這個網段沒有任何已知紀錄。");
  return { el: card("s-subnet", `網段 ${s.cidr}`, `共 ${fmt(s.size)} 個位址，已知 ${s.items.length} 個`, body), title: "網段清單", count: s.items.length };
}

function secTicket(d) {
  const t = d.ticket;
  const parts = [];
  if (t.tickets.length) parts.push(kvTable(t.tickets));
  if (t.reports.length) parts.push(h("h3", null, "月報原始通報"), h("div", { class: "recs" }, t.reports.map(recordBox)));
  if (t.logs.length) parts.push(h("h3", null, `事件紀錄（${t.log_count}）`), table([
    { label: "時間", key: "event_time", link: false, cls: "nowrap" }, { label: "事件", key: "title", link: false },
    { label: "來源", render: x => linkify(`${x.src_ip || ""} ${x.src_country || ""}`) },
    { label: "目標", render: x => linkify(`${x.tgt_name || ""} ${x.tgt_ip || ""}`) },
    { label: "處置", key: "action", link: false }, { label: "等級", key: "severity", link: false },
    { label: "URL", render: x => x.url ? h("code", { class: "clip" }, x.url) : "" }], t.logs, { limit: 50 }));
  if (!parts.length) parts.push(h("p", { class: "empty" }, "找不到這張事件單。"));
  return { el: card("s-ticket", `事件單 ${t.no}`, null, parts), title: "事件單" };
}

function secDeep(d) {
  const out = h("div");
  const btn = h("button", { class: "btn primary", type: "button", onclick: async () => {
    btn.disabled = true;
    out.replaceChildren(h("p", null, h("span", { class: "spinner" }), "掃描兩個資料庫的所有文字欄位…"));
    try {
      const r = await fetch(`/api/deep?${new URLSearchParams({ q: d.query })}`);
      const x = await r.json();
      if (!r.ok) throw new Error(x.error || r.statusText);
      out.replaceChildren(
        h("p", { class: "subtle" }, `${x.tables.length} 張表有命中，耗時 ${x.elapsed}s`),
        ...x.tables.map(t => h("details", { class: "src" },
          h("summary", null, h("span", null, `${t.db} · ${t.table}`),
            h("span", { class: "cnt" }, `${t.count} 筆 · ${Object.keys(t.hit_cols).join("、")}`)),
          h("div", { class: "recs" }, t.rows.map(r => recordBox(Object.assign({ _matched: r.hit_cols }, r.row)))))));
    } catch (e) {
      out.replaceChildren(h("p", { class: "status error" }, `掃描失敗：${e.message}`));
    } finally { btn.disabled = false; }
  } }, `全文掃描「${d.query}」`);
  return { el: card("s-deep", "全文掃描", "不經關聯推導，直接搜尋所有表的所有文字欄位",
    h("p", { class: "subtle" }, "用來確認有沒有遺漏，例如只出現在備註或其他未建模的表。"), btn, out), title: "全文掃描" };
}

/* ---------- 匯出 ---------- */
function summaryText(d) {
  const p = d.profile, L = [];
  L.push(`# ${p.hostnames.join(" / ") || p.ips[0] || d.query}`);
  L.push(`查詢：${d.query}（${new Date().toLocaleString("zh-TW")}）`, "");
  const kv = [["用途", p.purpose], ["作業系統", p.os], ["網路區域", p.zone], ["位置", p.site], ["系統別", p.system_category],
    ["保管人", p.custodian], ["維護廠商", p.vendor], ["IP", p.ips.join(", ")], ["MAC", p.macs.join(", ")],
    ["備援端 IP", p.related_ips.join(", ")], ["最後回報", p.last_seen]];
  for (const [k, v] of kv) if (v) L.push(`- ${k}：${v}`);
  if (d.paths.length) {
    L.push("", "## 網路路徑");
    for (const x of d.paths) L.push(`- ${x.purpose || ""}：${[x.taipei.public, x.taipei.vip, x.taipei.lan, x.taipei.host].filter(Boolean).join(" → ")}${x.status ? "（" + x.status + "）" : ""}`);
  }
  if (d.findings.length) {
    L.push("", "## 發現與風險");
    for (const f of d.findings) L.push(`- [${SEV_LABEL[f.severity]}] ${f.title}${f.detail ? "：" + f.detail.replace(/\n/g, "；") : ""}`);
  }
  const t = d.soc.target;
  if (t) {
    L.push("", "## SOC", `- 被當成目標 ${fmt(t.summary.n)} 筆、${t.summary.tickets} 張單（${short(t.summary.first_time, 10)} ～ ${short(t.summary.last_time, 10)}）`);
    for (const x of t.by_title.slice(0, 5)) L.push(`  - ${x.title}：${fmt(x.n)} 筆（已阻擋 ${fmt(x.blocked)}）`);
  }
  if (d.firewall.length) {
    L.push("", "## 防火牆規則");
    for (const r of d.firewall) L.push(`- ${r.rule_id} ${r.name}：${r.src.join(",")} → ${r.dst.join(",")} ${r.ports.join(",")} ${r.action}`);
  }
  return L.join("\n");
}
async function copySummary(btn) {
  try { await navigator.clipboard.writeText(summaryText(current)); btn.textContent = "已複製"; }
  catch { btn.textContent = "複製失敗"; }
  setTimeout(() => (btn.textContent = "複製摘要"), 1500);
}
function downloadJson() {
  const blob = new Blob([JSON.stringify(current, null, 2)], { type: "application/json" });
  const a = h("a", { href: URL.createObjectURL(blob), download: `tccmdb-${current.query.replace(/[^\w.-]+/g, "_")}.json` });
  document.body.append(a); a.click(); a.remove();
}

/* ---------- 啟動 ---------- */
$("#search-form").addEventListener("submit", e => { e.preventDefault(); const q = $("#q").value.trim(); if (q) go(q); });
document.querySelectorAll(".ex").forEach(b => b.addEventListener("click", () => go(b.dataset.q)));
window.addEventListener("popstate", () => {
  const u = new URL(location.href);
  const q = u.searchParams.get("q");
  $("#q").value = q || "";
  q ? run(q, u.searchParams.get("host")) : showWelcome();
});
renderHistory();
{
  const u = new URL(location.href);
  const q = u.searchParams.get("q");
  if (q) { $("#q").value = q; run(q, u.searchParams.get("host")); }
}
