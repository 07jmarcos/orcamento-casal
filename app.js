/* Orçamento do Casal — web app com criptografia de ponta a ponta.
   Os dados ficam num repositório PRIVADO do GitHub, sempre criptografados (AES-256-GCM)
   com uma chave derivada da senha do casal (PBKDF2-SHA256, 600 mil iterações).
   A senha e a chave nunca saem do aparelho. Os nomes dos arquivos também são opacos (HMAC). */
(function () {
"use strict";

/* ===================== utilidades ===================== */
const $ = s => document.querySelector(s);
const te = new TextEncoder(), td = new TextDecoder();
const b64 = buf => { let s = ""; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("");
const brl = v => (v < 0 ? "-" : "") + "R$ " + Math.abs(v).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const brl0 = v => "R$ " + Math.round(v).toLocaleString("pt-BR");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
const pad = n => String(n).padStart(2, "0");
const ymOf = d => d.getFullYear() + "-" + pad(d.getMonth() + 1);
const todayISO = () => { const d = new Date(); return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); };
const addMonths = (ym, n) => { let [y, m] = ym.split("-").map(Number); m += n; y += Math.floor((m - 1) / 12); m = ((m - 1) % 12 + 12) % 12 + 1; return y + "-" + pad(m); };
const MESES = ["janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"];
const mesNome = ym => { const [y, m] = ym.split("-").map(Number); return MESES[m - 1][0].toUpperCase() + MESES[m - 1].slice(1) + " " + y; };
const parseMoney = s => { s = String(s).trim().replace(/[R$\s]/g, ""); if (s.includes(",")) s = s.replace(/\./g, "").replace(",", "."); const v = parseFloat(s); return isFinite(v) ? Math.round(v * 100) / 100 : NaN; };
const uid = () => Date.now().toString(36) + "-" + b64(crypto.getRandomValues(new Uint8Array(6))).replace(/[^a-zA-Z0-9]/g, "");
const QUEM = { joao: "João", sara: "Sara" };

/* ===================== armazenamento local (IndexedDB) ===================== */
const idb = (() => {
  let dbp = null;
  const open = () => dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open("orcamento", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  }));
  const tx = async (mode, fn) => { const db = await open(); return new Promise((res, rej) => { const t = db.transaction("kv", mode); const st = t.objectStore("kv"); const r = fn(st); t.oncomplete = () => res(r && r.result); t.onerror = () => rej(t.error); }); };
  return {
    get: k => tx("readonly", s => s.get(k)),
    set: (k, v) => tx("readwrite", s => s.put(v, k)),
    del: k => tx("readwrite", s => s.delete(k)),
    clear: () => tx("readwrite", s => s.clear()),
  };
})();

/* ===================== criptografia ===================== */
const ITER = 600000;
async function deriveKeys(senha, saltB64, iter) {
  const base = await crypto.subtle.importKey("raw", te.encode(senha.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(saltB64), iterations: iter, hash: "SHA-256" }, base, 512);
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  const mac = await crypto.subtle.importKey("raw", bits.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return { aes, mac };
}
async function seal(obj, logical) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(logical) }, S.keys.aes, te.encode(JSON.stringify(obj)));
  return { v: 1, iv: b64(iv), ct: b64(ct) };
}
async function open_(env, logical) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(env.iv), additionalData: te.encode(logical) }, S.keys.aes, unb64(env.ct));
  return JSON.parse(td.decode(pt));
}
async function fileName(logical) {
  if (logical === "meta") return "meta.json";
  const sig = await crypto.subtle.sign("HMAC", S.keys.mac, te.encode(logical));
  return "d/" + hex(sig).slice(0, 40) + ".json";
}

/* ===================== GitHub (repositório privado) ===================== */
const API = "https://api.github.com";
async function gh(path, method, body) {
  const r = await fetch(`${API}/repos/${S.repo}/contents/${path}`, {
    method: method || "GET", cache: "no-store", referrerPolicy: "no-referrer",
    headers: { Authorization: "Bearer " + S.token, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return r;
}
const utf8b64 = s => b64(te.encode(s));
const fromB64utf8 = s => td.decode(unb64(s.replace(/\n/g, "")));
async function remoteGet(logical) {
  const r = await gh(await fileName(logical));
  if (r.status === 404) return { sha: null, env: null };
  if (!r.ok) throw httpErr(r);
  const j = await r.json();
  return { sha: j.sha, env: JSON.parse(fromB64utf8(j.content)) };
}
async function remotePut(logical, env, sha) {
  const r = await gh(await fileName(logical), "PUT", { message: "atualização", content: utf8b64(JSON.stringify(env)), ...(sha ? { sha } : {}) });
  if (!r.ok) throw httpErr(r);
  return (await r.json()).content.sha;
}
function httpErr(r) { const e = new Error("HTTP " + r.status); e.status = r.status; return e; }

/* ===================== documentos e sincronização =====================
   Tipos de documento (lógicos):
   - "config"               → { f: { cfg: {v, t} } }
   - "receb/AAAA-MM"        → { f: { campo: {v, t} } }   (último a gravar vence por campo)
   - "gastos/AAAA-MM/quem"  → { itens: {id: gasto}, apagados: {id: t} }
*/
const DOCS = new Map(); // logical -> {doc, sha, dirty}
const emptyDoc = l => l.startsWith("gastos/") ? { itens: {}, apagados: {} } : { f: {} };
function merge(l, a, b) {
  if (!a) return b; if (!b) return a;
  if (l.startsWith("gastos/")) {
    const apagados = { ...a.apagados, ...b.apagados }, itens = { ...a.itens };
    for (const [id, g] of Object.entries(b.itens || {})) if (!itens[id] || (g.t || 0) > (itens[id].t || 0)) itens[id] = g;
    for (const id of Object.keys(apagados)) delete itens[id];
    return { itens, apagados };
  }
  const f = { ...a.f };
  for (const [k, x] of Object.entries(b.f || {})) if (!f[k] || (x.t || 0) > (f[k].t || 0)) f[k] = x;
  return { f };
}
async function persistLocal(l) { const d = DOCS.get(l); await idb.set("doc:" + l, { env: await seal(d.doc, l), sha: d.sha, dirty: d.dirty }); }
async function loadLocal(l) { const x = await idb.get("doc:" + l); if (!x) return null; return { doc: await open_(x.env, l), sha: x.sha, dirty: x.dirty }; }

async function ensure(list, force) {
  await Promise.all(list.map(async l => {
    if (DOCS.has(l) && !force) return;
    if (!DOCS.has(l)) { const loc = await loadLocal(l).catch(() => null); DOCS.set(l, loc || { doc: emptyDoc(l), sha: null, dirty: false }); }
    try {
      const rem = await remoteGet(l);
      const cur = DOCS.get(l);
      const remDoc = rem.env ? await open_(rem.env, l) : null;
      const doc = cur.dirty ? merge(l, remDoc, cur.doc) : (remDoc || emptyDoc(l));
      DOCS.set(l, { doc, sha: rem.sha, dirty: cur.dirty });
      await persistLocal(l);
      setOnline(true);
    } catch (e) { handleNetErr(e); }
  }));
  rebuild();
}
let flushing = Promise.resolve();
function save(l) {
  const d = DOCS.get(l); d.dirty = true;
  rebuild(); render();
  persistLocal(l).catch(() => {});
  flushing = flushing.then(() => flush(l)).catch(() => {});
  return flushing;
}
async function flush(l) {
  setSync("salvando…");
  for (let tent = 0; tent < 4; tent++) {
    const d = DOCS.get(l); if (!d || !d.dirty) break;
    try {
      const rem = await remoteGet(l);
      const remDoc = rem.env ? await open_(rem.env, l) : null;
      const doc = merge(l, remDoc, d.doc);
      const sha = await remotePut(l, await seal(doc, l), rem.sha);
      DOCS.set(l, { doc, sha, dirty: false }); await persistLocal(l);
      setOnline(true); rebuild(); render(); return;
    } catch (e) {
      if (e.status === 409 || e.status === 422) continue; // outro aparelho gravou ao mesmo tempo: mescla e tenta de novo
      handleNetErr(e); return;
    }
  }
}
async function flushAll() { for (const [l, d] of DOCS) if (d.dirty) await flush(l); }
function setSync(t) { const el = $("#sync"); if (el) el.textContent = t; }
function setOnline(ok) {
  const pend = [...DOCS.values()].some(d => d.dirty);
  setSync(ok ? (pend ? "salvando…" : "🔒 sincronizado · criptografado") : "📴 sem conexão — os lançamentos serão enviados quando voltar");
}
function handleNetErr(e) {
  if (e && e.status === 401) { toast("Token do GitHub inválido ou expirado. Configure de novo em Ajustes.", "bad", 6000); }
  else if (e && e.status === 403) { toast("O GitHub recusou o acesso (403). Confira as permissões do token.", "bad", 6000); }
  setOnline(false);
}

/* ===================== estado ===================== */
const S = { keys: null, token: null, repo: null, quem: "joao", cfg: null, gastos: [], mes: ymOf(new Date()), tab: "mes", catSel: null, draft: null, delArm: null };

function rebuild() {
  const c = DOCS.get("config"); S.cfg = c && c.doc.f.cfg ? c.doc.f.cfg.v : null;
  const out = [];
  for (const [l, d] of DOCS) if (l.startsWith("gastos/")) {
    const [, mes, quem] = l.split("/");
    for (const [id, g] of Object.entries(d.doc.itens || {})) out.push({ ...g, id, mes, quem, _doc: l });
  }
  S.gastos = out;
}
function recebDo(ym) {
  const d = DOCS.get("receb/" + ym); const f = d ? d.doc.f : {}; const o = { pagos: {}, salarioSara: false, premiacao: 0 };
  for (const [k, x] of Object.entries(f)) { if (k.startsWith("pago:")) { if (x.v) o.pagos[k.slice(5)] = true; } else o[k] = x.v; }
  return o;
}
const mesDocs = ym => ["gastos/" + ym + "/joao", "gastos/" + ym + "/sara", "receb/" + ym];

/* ===================== cálculos ===================== */
function faseDo(ym) {
  if (!S.cfg || !S.cfg.fases) return null; let f = null;
  for (const x of [...S.cfg.fases].sort((a, b) => a.inicio.localeCompare(b.inicio))) if (x.inicio <= ym) f = x;
  return f || S.cfg.fases[0];
}
function renda(ym) {
  const c = S.cfg; const bruta = (c.alunos || []).filter(a => a.ativo !== false).reduce((s, a) => s + (+a.valor || 0), 0);
  const imp = +c.impostosMensais || 0, sara = +c.salarioSara || 0, fixa = bruta - imp + sara, fase = faseDo(ym);
  const premNaBase = fase && +fase.premiacaoNaBase || 0;
  return { bruta, imp, joao: bruta - imp, sara, fixa, premNaBase, base: fixa + premNaBase, prem: +recebDo(ym).premiacao || 0, premInvest: !!(fase && fase.premiacaoParaInvestir) };
}
const fixosDoMes = ym => (S.cfg.fixos || []).filter(f => (!f.ate || f.ate >= ym) && (!f.desde || f.desde <= ym));
const gastosDoMes = ym => S.gastos.filter(g => g.mes === ym);
const catById = id => ((S.cfg && S.cfg.categorias) || []).find(c => c.id === id) || { id, nome: id, emoji: "•" };
function resumo(ym) {
  const fase = faseDo(ym), r = renda(ym), gm = gastosDoMes(ym);
  return (S.cfg.categorias || []).map(c => {
    const pct = fase && fase.pcts ? (+fase.pcts[c.id] || 0) : 0;
    let lim = r.base * pct / 100; if (c.tipo === "meta" && r.premInvest) lim += r.prem;
    const usado = gm.filter(g => g.cat === c.id).reduce((s, g) => s + (+g.valor || 0), 0);
    const p = lim > 0 ? usado / lim : (usado > 0 ? Infinity : 0);
    let st = "ok"; if (c.tipo === "meta") st = "meta"; else if (p >= 1) st = "bad"; else if (p >= .9) st = "warn";
    return { ...c, pct, lim, usado, p, st };
  });
}

/* ===================== telas ===================== */
function render() {
  if (!S.keys) return;
  $("#mesTitulo").textContent = mesNome(S.mes);
  document.querySelectorAll("nav.tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === S.tab));
  $("#fab").style.display = (S.tab === "mes" || S.tab === "extrato") ? "" : "none";
  const v = $("#view");
  if (!S.cfg) { v.innerHTML = '<div class="card">Carregando a configuração… Se não aparecer, confira a conexão.</div>'; return; }
  if (S.tab === "mes") v.innerHTML = viewMes();
  else if (S.tab === "extrato") v.innerHTML = viewExtrato();
  else if (S.tab === "renda") v.innerHTML = viewRenda();
  else v.innerHTML = viewAjustes();
  bindView();
}
function viewMes() {
  const r = renda(S.mes), rs = resumo(S.mes), fase = faseDo(S.mes);
  const gastoTotal = rs.filter(c => c.tipo !== "meta").reduce((s, c) => s + c.usado, 0);
  const invest = rs.filter(c => c.tipo === "meta").reduce((s, c) => s + c.usado, 0);
  const limGastos = rs.filter(c => c.tipo !== "meta").reduce((s, c) => s + c.lim, 0);
  const sobra = r.base + (r.premInvest ? r.prem : 0) - gastoTotal - invest;
  const gm = gastosDoMes(S.mes).filter(g => catById(g.cat).tipo !== "meta");
  const porJ = gm.filter(g => g.quem === "joao").reduce((s, g) => s + (+g.valor || 0), 0), porS = gastoTotal - porJ;
  let h = "";
  rs.filter(c => c.st === "bad").forEach(c => h += `<div class="alert bad">⚠️ <b>${esc(c.nome)}</b> passou do limite em <b>${brl(c.usado - c.lim)}</b> (${Math.round(c.p * 100)}%).</div>`);
  const meta = rs.find(c => c.tipo === "meta");
  if (meta && meta.lim > 0 && meta.usado < meta.lim && S.mes === ymOf(new Date())) h += `<div class="alert info">💰 Pague-se primeiro: faltam <b>${brl(meta.lim - meta.usado)}</b> para a meta de investimento do mês.</div>`;
  const fixos = fixosDoMes(S.mes), lancados = gastosDoMes(S.mes).some(g => g.origem === "fixo");
  if (fixos.length && !lancados) {
    const tot = fixos.reduce((s, f) => s + (+f.valor || 0), 0);
    h += `<div class="card"><div class="row"><div><b>Gastos fixos de ${esc(MESES[+S.mes.slice(5) - 1])}</b><div class="small">${fixos.length} contas · ${brl(tot)}</div></div><button class="ghost" id="lancarFixos">Lançar</button></div></div>`;
  }
  h += `<div class="card">
    <div class="row"><span class="small">Base do orçamento do casal</span><span class="pill">${esc(fase ? fase.nome : "")}</span></div>
    <div class="big">${brl(r.base)}</div>
    <div class="small">Renda fixa ${brl0(r.fixa)} (João ${brl0(r.joao)} · Sara ${brl0(r.sara)})${r.premNaBase ? ` + premiação prevista ${brl0(r.premNaBase)}` : ""}</div>
    ${r.premInvest ? `<div class="small" style="color:var(--meta)">Premiação do mês ${brl0(r.prem)} → vai inteira para investimentos</div>` : ""}
    <div style="height:10px"></div>
    <div class="row"><span>Gasto no mês</span><b>${brl(gastoTotal)}</b></div><div class="small">João ${brl0(porJ)} · Sara ${brl0(porS)}</div>
    <div class="bar"><i style="width:${Math.min(100, limGastos ? gastoTotal / limGastos * 100 : 0)}%;background:${gastoTotal > limGastos ? "var(--bad)" : gastoTotal > .8 * limGastos ? "var(--warn)" : "var(--ok)"}"></i></div>
    <div class="row small" style="margin-top:4px"><span>de ${brl0(limGastos)} planejados para gastos</span><span>${limGastos ? Math.round(gastoTotal / limGastos * 100) : 0}%</span></div>
    <div style="height:8px"></div>
    <div class="row"><span>Investido</span><b style="color:var(--meta)">${brl(invest)}</b></div>
    <div class="row"><span>Saldo (base − gastos − investido)</span><b style="color:${sobra < 0 ? "var(--bad)" : "var(--ink)"}">${brl(sobra)}</b></div>
  </div><div class="card"><h3>Por área</h3>`;
  rs.forEach(c => {
    const w = c.lim > 0 ? Math.min(100, c.usado / c.lim * 100) : (c.usado > 0 ? 100 : 0);
    let tag = ""; if (c.st === "bad") tag = '<span class="tag bad">estourou</span>'; else if (c.st === "warn") tag = '<span class="tag warn">perto</span>'; else if (c.st === "meta") tag = c.usado >= c.lim && c.lim > 0 ? '<span class="tag ok">meta batida</span>' : '<span class="tag meta">meta</span>';
    const resto = c.tipo === "meta" ? (c.lim - c.usado > 0 ? "faltam " + brl0(c.lim - c.usado) : "✓") : (c.lim - c.usado >= 0 ? "restam " + brl0(c.lim - c.usado) : "+" + brl0(c.usado - c.lim));
    h += `<div class="cat st-${c.st}"><div class="row"><span class="name">${esc(c.emoji || "")} ${esc(c.nome)}${tag}</span><span class="vals">${brl0(c.usado)} / ${brl0(c.lim)}</span></div>
      <div class="bar"><i style="width:${w}%"></i></div><div class="row small" style="margin-top:3px"><span>${c.pct}% da base</span><span>${resto}</span></div></div>`;
  });
  return h + "</div>";
}
function viewExtrato() {
  const gm = gastosDoMes(S.mes).slice().sort((a, b) => (b.data || "").localeCompare(a.data || "") || ((b.criado || 0) - (a.criado || 0)));
  if (!gm.length) return '<div class="card center muted">Nenhum gasto registrado neste mês.<br>Toque em + para registrar.</div>';
  const tot = gm.filter(g => catById(g.cat).tipo !== "meta").reduce((s, g) => s + (+g.valor || 0), 0);
  let h = `<div class="card"><div class="row"><span>${gm.length} lançamentos</span><b>${brl(tot)}</b></div><div class="small">Toque em um lançamento para excluir.</div></div><div class="card">`, last = "";
  gm.forEach(g => {
    if (g.data !== last) { last = g.data; const [, m, d] = (g.data || "--").split("-"); h += `<div class="daylbl">${d}/${m}</div>`; }
    const c = catById(g.cat), armed = S.delArm === g.id;
    h += `<div class="tx" data-id="${esc(g.id)}"><div><div class="d">${esc(g.desc || c.nome)}</div><div class="small">${esc(QUEM[g.quem] || "")} · ${esc(c.emoji || "")} ${esc(c.nome)}${g.parcela ? " · parcela " + esc(g.parcela) : ""}${g.origem === "fixo" ? " · fixo" : ""}</div></div>
      <div style="text-align:right">${armed ? '<button class="ghost" data-del="' + esc(g.id) + '" style="color:var(--bad);border-color:var(--bad)">Excluir</button>' : '<div class="v">' + brl(+g.valor || 0) + '</div>'}</div></div>`;
  });
  return h + "</div>";
}
function viewRenda() {
  const c = S.cfg, r = renda(S.mes), rec = recebDo(S.mes), pagos = rec.pagos;
  const ativos = (c.alunos || []).filter(a => a.ativo !== false);
  const recebido = ativos.filter(a => pagos[a.nome]).reduce((s, a) => s + (+a.valor || 0), 0);
  let h = `<div class="card"><h3>Sara</h3>
    <div class="pay"><div><b>Salário CLT</b><div class="small">${brl(r.sara)} previsto</div></div><button class="toggle ${rec.salarioSara ? "on" : ""}" id="salSara">${rec.salarioSara ? "✓ recebido" : "marcar recebido"}</button></div>
    <label>Premiação de ${esc(MESES[+S.mes.slice(5) - 1])} (R$)</label>
    <div class="two"><input id="premInput" inputmode="decimal" placeholder="0,00" value="${r.prem ? esc(String(r.prem).replace(".", ",")) : ""}"><button class="ghost" id="premSalvar">Salvar</button></div>
    <div class="small" style="margin-top:6px">${r.premInvest ? "Nesta fase a premiação inteira vira meta de investimento." : `Nesta fase o orçamento já conta com ${brl0(r.premNaBase)} de premiação; o que vier acima disso vai para investimentos.`}</div></div>
    <div class="card"><div class="small">João — recebido dos alunos em ${esc(mesNome(S.mes).toLowerCase())}</div><div class="big">${brl(recebido)}</div>
    <div class="bar"><i style="width:${r.bruta ? Math.min(100, recebido / r.bruta * 100) : 0}%;background:var(--meta)"></i></div>
    <div class="row small" style="margin-top:4px"><span>de ${brl(r.bruta)} previstos</span><span>falta ${brl(Math.max(0, r.bruta - recebido))}</span></div></div><div class="card"><h3>Alunos</h3>`;
  ativos.slice().sort((a, b) => (!!pagos[a.nome]) - (!!pagos[b.nome]) || b.valor - a.valor).forEach(a => {
    const on = !!pagos[a.nome];
    h += `<div class="pay"><div><b>${esc(a.nome)}</b><div class="small">${brl(+a.valor || 0)}</div></div><button class="toggle ${on ? "on" : ""}" data-pago="${esc(a.nome)}">${on ? "✓ pago" : "marcar pago"}</button></div>`;
  });
  return h + `</div><div class="small center">Os limites usam a renda fixa prevista. Edite alunos e salário em Ajustes.</div>`;
}
function viewAjustes() {
  const c = S.cfg, d = S.draft || (S.draft = JSON.parse(JSON.stringify({ alunos: c.alunos || [], impostosMensais: c.impostosMensais || 0, salarioSara: c.salarioSara || 0, fixos: c.fixos || [], fases: c.fases || [] })));
  const fase = d.fases.slice().sort((a, b) => a.inicio.localeCompare(b.inicio)).filter(f => f.inicio <= S.mes).pop() || d.fases[0];
  let h = `<div class="card"><h3>Este aparelho</h3><div class="small">Usado por <b>${esc(QUEM[S.quem])}</b> · dados criptografados no repositório ${esc(S.repo)}</div>
    <div class="two" style="margin-top:10px"><button class="ghost" id="trocarQuem">Trocar para ${S.quem === "joao" ? "Sara" : "João"}</button><button class="ghost" id="bloquear">Bloquear app</button></div>
    <div style="height:8px"></div><button class="ghost" id="exportar" style="width:100%">Copiar backup (texto criptografado)</button></div>`;
  h += `<div class="card"><h3>Alunos (renda bruta)</h3>`;
  d.alunos.forEach((a, i) => h += `<div class="grid-edit"><input data-a="${i}" data-k="nome" value="${esc(a.nome)}"><input data-a="${i}" data-k="valor" inputmode="decimal" value="${esc(String(a.valor).replace(".", ","))}"><button class="x" data-rma="${i}">×</button></div>`);
  h += `<button class="link" id="addAluno">+ adicionar aluno</button>
    <label>Impostos + contador por mês (R$)</label><input id="impostos" inputmode="decimal" value="${esc(String(d.impostosMensais).replace(".", ","))}">
    <label>Salário líquido da Sara (R$)</label><input id="salarioSara" inputmode="decimal" value="${esc(String(d.salarioSara).replace(".", ","))}"></div>`;
  if (fase) {
    const tot = Object.values(fase.pcts).reduce((s, v) => s + (+v || 0), 0);
    h += `<div class="card"><h3>Percentuais — ${esc(fase.nome)}</h3><div class="small" style="margin-bottom:8px">Vale a partir de ${esc(mesNome(fase.inicio).toLowerCase())}. Soma: <b style="color:${Math.round(tot) === 100 ? "var(--ok)" : "var(--bad)"}">${tot}%</b></div>`;
    (c.categorias || []).forEach(cat => h += `<div class="grid-edit" style="grid-template-columns:1fr 92px"><span>${esc(cat.emoji)} ${esc(cat.nome)}</span><input data-pct="${esc(cat.id)}" data-fase="${esc(fase.inicio)}" inputmode="decimal" value="${esc(fase.pcts[cat.id] ?? 0)}"></div>`);
    h += `</div>`;
  }
  h += `<div class="card"><h3>Gastos fixos mensais</h3><div class="small" style="margin-bottom:8px">Lançados com um toque no início de cada mês.</div>`;
  d.fixos.forEach((f, i) => h += `<div style="margin-bottom:12px"><div class="grid-edit"><input data-f="${i}" data-k="desc" value="${esc(f.desc)}"><input data-f="${i}" data-k="valor" inputmode="decimal" value="${esc(String(f.valor).replace(".", ","))}"><button class="x" data-rmf="${i}">×</button></div>
    <div class="two"><select data-f="${i}" data-k="cat">${(c.categorias || []).map(cc => `<option value="${esc(cc.id)}" ${cc.id === f.cat ? "selected" : ""}>${esc(cc.emoji)} ${esc(cc.nome)}</option>`).join("")}</select><select data-f="${i}" data-k="quem"><option value="joao" ${(f.quem || "joao") === "joao" ? "selected" : ""}>João paga</option><option value="sara" ${f.quem === "sara" ? "selected" : ""}>Sara paga</option></select></div>
    <div class="two" style="margin-top:6px"><input data-f="${i}" data-k="desde" placeholder="desde (AAAA-MM)" value="${esc(f.desde || "")}"><input data-f="${i}" data-k="ate" placeholder="até (AAAA-MM)" value="${esc(f.ate || "")}"></div></div>`);
  h += `<button class="link" id="addFixo">+ adicionar fixo</button></div>
    <button class="primary" id="salvarAjustes">Salvar ajustes</button><div style="height:8px"></div><button class="ghost" id="descartar" style="width:100%">Descartar alterações</button>`;
  return h;
}

/* ===================== ações ===================== */
function bindView() {
  const v = $("#view");
  const lf = $("#lancarFixos"); if (lf) lf.onclick = lancarFixos;
  v.querySelectorAll(".tx").forEach(el => el.onclick = e => {
    const del = e.target.closest("[data-del]"); if (del) { e.stopPropagation(); excluir(del.dataset.del); return; }
    S.delArm = S.delArm === el.dataset.id ? null : el.dataset.id; render();
  });
  v.querySelectorAll("[data-pago]").forEach(b => b.onclick = () => { const k = "pago:" + b.dataset.pago; setCampo("receb/" + S.mes, k, !recebDo(S.mes).pagos[b.dataset.pago]); });
  const ss = $("#salSara"); if (ss) ss.onclick = () => setCampo("receb/" + S.mes, "salarioSara", !recebDo(S.mes).salarioSara);
  const ps = $("#premSalvar"); if (ps) ps.onclick = () => { const val = parseMoney($("#premInput").value || "0"); if (!(val >= 0)) { toast("Valor inválido.", "bad"); return; } setCampo("receb/" + S.mes, "premiacao", val); toast("Premiação salva: " + brl(val), "meta"); };
  if (S.tab !== "ajustes") return;
  const d = S.draft;
  v.querySelectorAll("[data-a]").forEach(i => i.oninput = () => { const a = d.alunos[+i.dataset.a]; a[i.dataset.k] = i.dataset.k === "valor" ? (parseMoney(i.value) || 0) : i.value; });
  v.querySelectorAll("[data-f]").forEach(i => i[i.tagName === "SELECT" ? "onchange" : "oninput"] = () => { const f = d.fixos[+i.dataset.f], k = i.dataset.k; f[k] = k === "valor" ? (parseMoney(i.value) || 0) : ((k === "ate" || k === "desde") ? (i.value.trim() || null) : i.value); });
  v.querySelectorAll("[data-pct]").forEach(i => i.oninput = () => { const f = d.fases.find(x => x.inicio === i.dataset.fase); const n = parseMoney(i.value); f.pcts[i.dataset.pct] = isFinite(n) ? n : 0; });
  v.querySelectorAll("[data-rma]").forEach(b => b.onclick = () => { d.alunos.splice(+b.dataset.rma, 1); render(); });
  v.querySelectorAll("[data-rmf]").forEach(b => b.onclick = () => { d.fixos.splice(+b.dataset.rmf, 1); render(); });
  $("#addAluno").onclick = () => { d.alunos.push({ nome: "Novo aluno", valor: 0, ativo: true }); render(); };
  $("#addFixo").onclick = () => { d.fixos.push({ desc: "Nova conta", valor: 0, cat: (S.cfg.categorias[0] || {}).id, quem: S.quem }); render(); };
  $("#impostos").oninput = e => d.impostosMensais = parseMoney(e.target.value) || 0;
  $("#salarioSara").oninput = e => d.salarioSara = parseMoney(e.target.value) || 0;
  $("#salvarAjustes").onclick = () => {
    for (const f of d.fases) { const t = Object.values(f.pcts).reduce((s, v) => s + (+v || 0), 0); if (Math.abs(t - 100) > 0.01) { toast("A soma dos percentuais de " + f.nome + " está em " + t + "%. Ajuste para 100%.", "bad"); return; } }
    const novo = { ...S.cfg, alunos: d.alunos.filter(a => a.nome.trim()), impostosMensais: d.impostosMensais, salarioSara: d.salarioSara, fixos: d.fixos.filter(f => f.desc.trim()), fases: d.fases };
    S.draft = null; setCampo("config", "cfg", novo); toast("Ajustes salvos.", "ok");
  };
  $("#descartar").onclick = () => { S.draft = null; render(); };
  $("#trocarQuem").onclick = async () => { S.quem = S.quem === "joao" ? "sara" : "joao"; await idb.set("quem", S.quem); toast("Este aparelho agora é de " + QUEM[S.quem] + ".", "ok"); render(); };
  $("#bloquear").onclick = bloquear;
  $("#exportar").onclick = exportar;
}
function setCampo(l, k, v) { const d = DOCS.get(l) || { doc: emptyDoc(l), sha: null, dirty: false }; DOCS.set(l, d); d.doc.f[k] = { v, t: Date.now() }; save(l); }
function addGasto(g) {
  const l = "gastos/" + g.mes + "/" + g.quem; const d = DOCS.get(l) || { doc: emptyDoc(l), sha: null, dirty: false }; DOCS.set(l, d);
  const id = uid(); const { mes, quem, ...resto } = g; d.doc.itens[id] = { ...resto, t: Date.now() }; return l;
}
function excluir(id) {
  const g = S.gastos.find(x => x.id === id); if (!g) return;
  const d = DOCS.get(g._doc); delete d.doc.itens[id]; d.doc.apagados[id] = Date.now(); S.delArm = null; save(g._doc); toast("Lançamento excluído.", "ok");
}
function lancarFixos() {
  const fixos = fixosDoMes(S.mes), touched = new Set();
  fixos.forEach((f, i) => touched.add(addGasto({ mes: S.mes, quem: f.quem || "joao", data: S.mes + "-01", valor: +f.valor || 0, cat: f.cat, desc: f.desc, origem: "fixo", criado: Date.now() + i })));
  touched.forEach(l => save(l)); toast(fixos.length + " gastos fixos lançados.", "ok");
}

/* formulário de gasto */
function openSheet() {
  const cats = S.cfg.categorias || [];
  if (!S.catSel) S.catSel = cats.find(c => c.id === "alimentacao") ? "alimentacao" : (cats[0] || {}).id;
  $("#fCats").innerHTML = cats.map(c => `<button type="button" class="chip ${c.id === S.catSel ? "on" : ""}" data-c="${esc(c.id)}">${esc(c.emoji)} ${esc(c.nome)}</button>`).join("");
  $("#fCats").querySelectorAll(".chip").forEach(b => b.onclick = () => { S.catSel = b.dataset.c; $("#fCats").querySelectorAll(".chip").forEach(x => x.classList.toggle("on", x === b)); });
  S.formQuem = S.quem;
  $("#fQuem").querySelectorAll(".chip").forEach(b => { b.classList.toggle("on", b.dataset.q === S.formQuem); b.onclick = () => { S.formQuem = b.dataset.q; $("#fQuem").querySelectorAll(".chip").forEach(x => x.classList.toggle("on", x === b)); }; });
  const hoje = todayISO(); $("#fData").value = S.mes === hoje.slice(0, 7) ? hoje : S.mes + "-01";
  $("#fParc").innerHTML = Array.from({ length: 12 }, (_, i) => `<option value="${i + 1}">${i ? (i + 1) + "x" : "À vista"}</option>`).join("");
  $("#fValor").value = ""; $("#fDesc").value = "";
  $("#sheetbg").style.display = "block"; $("#sheet").classList.add("open"); setTimeout(() => $("#fValor").focus(), 250);
}
function closeSheet() { $("#sheet").classList.remove("open"); $("#sheetbg").style.display = "none"; }
async function salvarGasto(e) {
  e.preventDefault();
  const valor = parseMoney($("#fValor").value); if (!(valor > 0)) { toast("Digite um valor válido.", "bad"); return; }
  const data = $("#fData").value || todayISO(), n = +$("#fParc").value || 1, desc = $("#fDesc").value.trim(), base = data.slice(0, 7), dia = data.slice(8, 10);
  const parc = Math.floor(valor / n * 100) / 100, ult = Math.round((valor - parc * (n - 1)) * 100) / 100, touched = new Set();
  const meses = Array.from({ length: n }, (_, i) => addMonths(base, i));
  await ensure(meses.flatMap(m => ["gastos/" + m + "/" + S.formQuem]));
  for (let i = 0; i < n; i++) {
    const ym = meses[i]; const g = { mes: ym, quem: S.formQuem, data: ym + "-" + (i ? "01" : dia), valor: i === n - 1 ? ult : parc, cat: S.catSel, desc: desc || catById(S.catSel).nome, origem: n > 1 ? "parcela" : "manual", criado: Date.now() + i };
    if (n > 1) g.parcela = (i + 1) + "/" + n; touched.add(addGasto(g));
  }
  const cat = S.catSel; closeSheet(); if (base !== S.mes) { S.mes = base; await ensure(mesDocs(S.mes)); }
  touched.forEach(l => save(l)); setTimeout(() => alertaCategoria(cat, base, n > 1 ? parc : valor), 60);
}
function alertaCategoria(catId, ym, valor) {
  const c = resumo(ym).find(x => x.id === catId); if (!c) return;
  if (c.tipo === "meta") { toast(c.usado >= c.lim ? `💰 Meta de investimento batida no mês! (${brl0(c.usado)})` : `💰 Aporte registrado. Faltam ${brl0(c.lim - c.usado)} para a meta.`, "meta", 4200); return; }
  const p = Math.round(c.p * 100);
  if (c.st === "bad") toast(`⚠️ ${c.emoji} ${c.nome}: passou do limite em ${brl(c.usado - c.lim)} (${p}% do previsto).`, "bad", 5200);
  else if (c.st === "warn") toast(`Atenção: ${c.emoji} ${c.nome} em ${p}%. Restam ${brl(c.lim - c.usado)} no mês.`, "warn", 4800);
  else toast(`${brl(valor)} em ${c.nome}. ${p}% usado — restam ${brl(c.lim - c.usado)}.`, "ok", 3500);
}
let tt = null;
function toast(msg, kind, ms) { const t = $("#toast"); t.className = "toast " + (kind || "ok"); t.textContent = msg; requestAnimationFrame(() => t.classList.add("show")); clearTimeout(tt); tt = setTimeout(() => t.classList.remove("show"), ms || 3000); }

async function bloquear() { await idb.clear(); DOCS.clear(); S.keys = null; location.reload(); }
async function exportar() {
  const out = {}; for (const [l, d] of DOCS) out[await fileName(l)] = await seal(d.doc, l);
  try { await navigator.clipboard.writeText(JSON.stringify(out)); toast("Backup criptografado copiado.", "ok"); } catch (e) { toast("Não foi possível copiar.", "bad"); }
}

/* ===================== configuração do aparelho ===================== */
function showSetup(mode) {
  $("#app").classList.add("hidden"); $("#setup").classList.remove("hidden");
  S.setupQuem = S.quem || "joao";
  $("#sQuem").querySelectorAll(".chip").forEach(b => { b.classList.toggle("on", b.dataset.q === S.setupQuem); b.onclick = () => { S.setupQuem = b.dataset.q; $("#sQuem").querySelectorAll(".chip").forEach(x => x.classList.toggle("on", x === b)); }; });
  $("#setupForm").onsubmit = doSetup;
}
async function doSetup(e) {
  e.preventDefault(); const err = $("#sErr"); err.textContent = ""; const btn = $("#sBtn");
  const token = $("#sToken").value.trim(), repo = $("#sRepo").value.trim().replace(/^https:\/\/github.com\//, "").replace(/\/$/, ""), senha = $("#sSenha").value;
  if (!token || !/^[\w.-]+\/[\w.-]+$/.test(repo)) { err.textContent = "Informe o token e o repositório (dono/nome)."; return; }
  if (senha.length < 10) { err.textContent = "A senha precisa ter pelo menos 10 caracteres."; return; }
  btn.disabled = true; btn.textContent = "Verificando…";
  try {
    S.token = token; S.repo = repo;
    const rr = await fetch(`${API}/repos/${repo}`, { cache: "no-store", headers: { Authorization: "Bearer " + token, Accept: "application/vnd.github+json" } });
    if (rr.status === 401) throw new Error("Token inválido.");
    if (!rr.ok) throw new Error("Não encontrei o repositório (verifique o nome e se o token tem acesso a ele).");
    const info = await rr.json(); if (!info.private) throw new Error("Por segurança, o repositório de dados precisa ser PRIVADO.");
    let r = await gh("meta.json"); let meta;
    if (r.status === 404) {
      if (!S.setupNovo) { S.setupNovo = true; $("#fsSenha2").classList.remove("hidden"); $("#fsImport").classList.remove("hidden"); $("#setupIntro").textContent = "Primeira configuração: escolha a senha do casal (guarde bem — sem ela os dados não podem ser recuperados) e, se tiver, importe o backup."; btn.disabled = false; btn.textContent = "Criar e entrar"; return; }
      if ($("#sSenha2").value !== senha) throw new Error("As senhas não conferem.");
      btn.textContent = "Gerando chave…";
      const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
      S.keys = await deriveKeys(senha, salt, ITER);
      meta = { v: 1, kdf: "PBKDF2-SHA256", iter: ITER, salt, check: await seal({ ok: "orcamento" }, "meta-check") };
      await remotePut("meta", meta, null);
      const f = $("#sBackup").files[0];
      if (f) { btn.textContent = "Importando backup…"; await importar(JSON.parse(await f.text())); }
    } else {
      if (!r.ok) throw httpErr(r);
      meta = JSON.parse(fromB64utf8((await r.json()).content));
      btn.textContent = "Gerando chave…";
      S.keys = await deriveKeys(senha, meta.salt, meta.iter);
      try { await open_(meta.check, "meta-check"); } catch (x) { S.keys = null; throw new Error("Senha incorreta."); }
    }
    S.quem = S.setupQuem;
    await idb.set("keys", S.keys); await idb.set("token", token); await idb.set("repo", repo); await idb.set("quem", S.quem);
    $("#sSenha").value = ""; $("#sSenha2").value = ""; $("#sToken").value = "";
    startApp();
  } catch (x) { err.textContent = x.message || String(x); btn.disabled = false; btn.textContent = S.setupNovo ? "Criar e entrar" : "Entrar"; }
}
async function importar(bk) {
  if (bk.config) { DOCS.set("config", { doc: { f: { cfg: { v: bk.config, t: Date.now() } } }, sha: null, dirty: true }); }
  for (const g of bk.gastos || []) {
    const l = "gastos/" + g.mes + "/" + (g.quem || "joao"); if (!DOCS.has(l)) DOCS.set(l, { doc: emptyDoc(l), sha: null, dirty: true });
    const { id, mes, quem, ...resto } = g; DOCS.get(l).doc.itens[id || uid()] = { ...resto, t: Date.now() };
  }
  for (const [mes, r] of Object.entries(bk.recebimentos || {})) {
    const l = "receb/" + mes, f = {}; for (const n of Object.keys(r.pagos || {})) f["pago:" + n] = { v: true, t: Date.now() };
    if (r.premiacao) f.premiacao = { v: r.premiacao, t: Date.now() }; if (r.salarioSara) f.salarioSara = { v: true, t: Date.now() };
    DOCS.set(l, { doc: { f }, sha: null, dirty: true });
  }
  for (const [l, d] of DOCS) if (d.dirty) await flush(l);
}

/* ===================== início ===================== */
async function startApp() {
  $("#setup").classList.add("hidden"); $("#app").classList.remove("hidden");
  render(); setSync("carregando…");
  await ensure(["config", ...mesDocs(S.mes)]); render(); flushAll();
}
async function boot() {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  try {
    const [keys, token, repo, quem] = await Promise.all([idb.get("keys"), idb.get("token"), idb.get("repo"), idb.get("quem")]);
    if (quem) S.quem = quem;
    if (keys && token && repo) { S.keys = keys; S.token = token; S.repo = repo; startApp(); return; }
  } catch (e) { /* IndexedDB indisponível */ }
  showSetup();
}
$("#prev").onclick = async () => { S.mes = addMonths(S.mes, -1); S.delArm = null; render(); await ensure(mesDocs(S.mes)); render(); };
$("#next").onclick = async () => { S.mes = addMonths(S.mes, 1); S.delArm = null; render(); await ensure(mesDocs(S.mes)); render(); };
document.querySelectorAll("nav.tabs button").forEach(b => b.onclick = () => { S.tab = b.dataset.tab; S.delArm = null; if (S.tab !== "ajustes") S.draft = null; render(); window.scrollTo(0, 0); });
$("#fab").onclick = () => { if (S.cfg) openSheet(); };
$("#sheetbg").onclick = closeSheet; $("#fCancel").onclick = closeSheet; $("#form").onsubmit = salvarGasto;
window.addEventListener("online", () => flushAll());
document.addEventListener("visibilitychange", async () => { if (document.visibilityState === "visible" && S.keys) { await flushAll(); await ensure(["config", ...mesDocs(S.mes)], true); render(); } });
boot();
})();
