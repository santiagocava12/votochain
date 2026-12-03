/* VotoChain · consola de pruebas.
 * Habla con los nodos por su API REST. Todo dato que viene de la cadena se
 * escapa antes de mostrarse (los títulos de las elecciones los escribe
 * cualquiera). Las contraseñas solo viajan al nodo local en cada operación.
 * Sin dependencias: <dialog> nativo para el panel y la paleta, View
 * Transitions para cambiar de sección y animaciones CSS que respetan
 * prefers-reduced-motion.
 */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (h, n = 10) => (h ? `${esc(String(h).slice(0, n))}…` : "—");  // devuelve HTML ya escapado
/* Hash recortado con los ceros iniciales resaltados: la prueba de trabajo a simple vista. */
function hashHtml(h, n = 20) {
  if (!h) return "—";
  const s = String(h).slice(0, n);
  const z = /^0*/.exec(s)[0];
  return `<span class="zeros">${esc(z)}</span>${esc(s.slice(z.length))}${String(h).length > n ? "…" : ""}`;
}
const fmtTime = (ms) => new Date(ms).toLocaleTimeString("es-MX", { hour12: false });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const icon = (name) => `<svg class="ic" aria-hidden="true"><use href="#i-${name}"/></svg>`;
/* Solo reescribe el DOM si el contenido cambió (no interrumpe clics ni foco). */
function setHtml(el, html) { if (el._last !== html) { el.innerHTML = html; el._last = html; } }

const HOME = location.origin.replace("localhost", "127.0.0.1");
const S = {
  nodes: [HOME],
  active: HOME,
  status: {},          // url -> status | null
  wallets: [],
  elections: [],
  pending: [],
  selectedElection: null,
  lastHeight: -1,
  lastTip: "",
  seenMax: -1,         // índice más alto ya dibujado, para animar solo los bloques nuevos
  badBlocks: new Set(),
  working: new Set(),  // nodos que están minando por orden del usuario
  receiptOk: sessionStorage.getItem("vc-receipt") === "1",
  tab: "chain",
};

/* ------------------------------------------------------------------ API */
async function api(path, body, node = S.active) {
  const opts = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  let res;
  try { res = await fetch(node + path, opts); }
  catch { throw new Error(`No se pudo contactar a ${node}. Revisa que el nodo siga corriendo.`); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error HTTP ${res.status}`);
  return data;
}

/* --------------------------------------------------- avisos apilados */
const TOAST_ICON = {
  ok: `<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>`,
  bad: `<svg viewBox="0 0 24 24"><path d="M7 7l10 10M17 7 7 17"/></svg>`,
  loading: "",
};
function toast(msg, kind = "ok") {
  const list = $("#toasts");
  const li = document.createElement("li");
  li.setAttribute("role", kind === "bad" ? "alert" : "status");
  const t = {
    el: li,
    update(m, k) {
      kind = k;
      li.className = `toast ${k}`;
      li.innerHTML = `<span class="dot">${TOAST_ICON[k]}</span><span>${esc(m)}</span>`;
      clearTimeout(t._timer);
      if (k !== "loading") t._timer = setTimeout(() => t.dismiss(), k === "bad" ? 7000 : 4000);
      return t;
    },
    dismiss() {
      if (!li.isConnected || li.classList.contains("leaving")) return;
      if (reducedMotion()) { li.remove(); return; }
      li.classList.add("leaving");
      li.addEventListener("animationend", () => li.remove(), { once: true });
    },
  };
  li.addEventListener("click", () => t.dismiss());
  list.appendChild(li);
  while (list.children.length > 4) list.firstElementChild.remove();
  return t.update(msg, kind);
}

async function withBusy(btn, fn) {
  if (btn) { btn.disabled = true; btn.classList.add("busy"); btn.setAttribute("aria-busy", "true"); }
  try { return await fn(); }
  catch (e) { toast(e.message, "bad"); }
  finally { if (btn) { btn.disabled = false; btn.classList.remove("busy"); btn.removeAttribute("aria-busy"); } }
}

/* --------------------------------------------- hash en el navegador */
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
const hex2bytes = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const bytes2hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const concat = (...arrs) => { const o = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0)); let i = 0; for (const a of arrs) { o.set(a, i); i += a.length; } return o; };
async function doubleSha256Hex(text) {
  return bytes2hex(await sha256(await sha256(new TextEncoder().encode(text))));
}
function tipColor(hash) {
  if (!hash) return "#9aa0b4";
  const h = parseInt(hash.slice(-6), 16) % 360;
  return `hsl(${h} 62% 46%)`;
}
const nodeName = (u) => esc(S.status[u]?.node_id || u.replace(/^https?:\/\//, ""));

/* ================================================================ red */
async function refreshNodes() {
  // descubrir pares desde el nodo que sirvió la página
  try {
    const st = await api("/api/status", undefined, HOME);
    const all = [HOME, ...st.peers].map((u) => u.replace("localhost", "127.0.0.1"));
    S.nodes = [...new Set(all)].sort();
  } catch { /* el nodo principal no responde: seguimos con lo conocido */ }
  await Promise.all(S.nodes.map(async (u) => {
    try { S.status[u] = await api("/api/status", undefined, u); }
    catch { S.status[u] = null; }
  }));
  renderNodes();
}

function renderNodes() {
  const html = S.nodes.map((u) => {
    const st = S.status[u];
    const sel = u === S.active ? " selected" : "";
    if (!st) return `<div class="node down${sel}" data-node="${esc(u)}"><div class="head"><span class="name">${esc(u)}</span><span class="badge bad">Sin respuesta</span></div></div>`;
    const badges = [
      st.online ? `<span class="badge ok">En línea</span>` : `<span class="badge warn">Desconectado</span>`,
      st.mining ? `<span class="badge mining">Minando</span>` : "",
      st.tampered ? `<span class="badge bad">Alterado</span>` : "",
    ].join("");
    const working = S.working.has(u) ? " working" : "";
    return `<div class="node${sel}${st.online ? "" : " offline"}${working}" data-node="${esc(u)}" tabindex="0" role="button" aria-pressed="${u === S.active}">
      <div class="head"><span class="name">${esc(st.node_id)}</span><span class="badges">${badges}</span></div>
      <div class="meta">
        <span>Altura</span><b>${esc(st.height)}</b>
        <span>Punta</span><b><span class="tip-swatch" style="background:${tipColor(st.tip)}"></span>${short(st.tip, 14)}</b>
        <span>Trabajo</span><b>≈ 2^${esc(st.work_log2)}</b>
        <span>Dificultad</span><b>${esc(st.difficulty_bits)} bits</b>
        <span>Pendientes</span><b>${esc(st.mempool)} tx</b>
      </div>
      <div class="actions">
        <button class="secondary" data-act="mine" data-node="${esc(u)}">Minar</button>
        <button class="secondary" data-act="automine" data-node="${esc(u)}">${st.automine ? "Detener auto" : "Auto-minar"}</button>
        <button class="secondary" data-act="net" data-node="${esc(u)}">${st.online ? "Desconectar" : "Reconectar"}</button>
      </div></div>`;
  }).join("");
  setHtml($("#nodes"), html);
  const st = S.status[S.active];
  $("#activeNodeLabel").textContent = st ? `${st.node_id} · ${S.active.replace(/^https?:\/\//, "")}` : S.active;
}

async function mineOn(u, btn) {
  S.working.add(u); renderNodes();
  const t = toast(`Minando en ${S.status[u]?.node_id || u}: buscando un nonce válido…`, "loading");
  try {
    const r = await api("/api/mine", {}, u);
    t.update(`Bloque #${r.index} minado: ${r.stats.attempts.toLocaleString("es-MX")} intentos en ${r.stats.seconds} s`, "ok");
  } catch (e) { t.update(e.message, "bad"); }
  finally { S.working.delete(u); }
  await tick(true);
}

async function selectNode(u) { S.active = u; S.lastHeight = -1; S.seenMax = -1; await tick(true); }

$("#nodes").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("button[data-act]");
  if (btn) {
    ev.stopPropagation();
    const u = btn.dataset.node, st = S.status[u];
    if (btn.dataset.act === "mine") { await withBusy(btn, () => mineOn(u, btn)); return; }
    await withBusy(btn, async () => {
      if (btn.dataset.act === "automine") {
        await api("/api/automine", { on: !st.automine }, u);
        toast(st.automine ? `Auto-minado detenido en ${st.node_id}` : `${st.node_id} minará bloques de forma continua`);
      } else if (btn.dataset.act === "net") {
        await api("/api/network", { online: !st.online }, u);
        toast(st.online ? `${st.node_id} quedó aislado de la red` : `${st.node_id} se reconectó a la red`);
      }
      await tick(true);
    });
    return;
  }
  const card = ev.target.closest(".node[data-node]");
  if (card) await selectNode(card.dataset.node);
});
$("#nodes").addEventListener("keydown", (ev) => {
  const card = ev.target.closest(".node[data-node]");
  if (card && ev.target === card && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); selectNode(card.dataset.node); }
});

async function refreshEvents() {
  try {
    const evs = await api("/api/events");
    $("#eventsNode").textContent = S.status[S.active]?.node_id ? `de ${S.status[S.active].node_id}` : "";
    const html = evs.slice(0, 60).map((e) =>
      `<li class="lv-${esc(e.level)}"><time>${fmtTime(e.ts)}</time><span>${esc(e.msg)}</span></li>`).join("");
    setHtml($("#events"), html);
  } catch { setHtml($("#events"), ""); }
}

/* ============================================================= cadena */
async function refreshChain(force = false) {
  const st = S.status[S.active];
  if (!st) return;
  setHtml($("#chainStats"), [
    ["Bloques", st.height + 1],
    ["Dificultad próxima", `${st.difficulty_bits} bits`],
    ["Intentos esperados", Number(st.expected_attempts).toLocaleString("es-MX")],
    ["Reajuste cada", `${st.retarget_interval} bloques`],
    ["Elecciones", st.elections],
  ].map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join(""));

  if (force || st.height !== S.lastHeight || st.tip !== S.lastTip) {
    const reorg = S.lastTip && st.height <= S.lastHeight && st.tip !== S.lastTip;
    S.lastHeight = st.height; S.lastTip = st.tip;
    const blocks = (await api("/api/blocks?limit=40")).reverse();
    const prevMax = reorg ? Infinity : S.seenMax;
    const strip = $("#chainStrip");
    strip.innerHTML = blocks.map((b, i) => {
      const prev = blocks[i - 1];
      const broken = prev && b.prev_hash !== prev.hash;
      const link = i === 0 ? "" : `<div class="link${broken ? " broken" : ""}" title="${broken ? "Enlace roto: prev_hash no coincide" : "prev_hash = hash del bloque anterior"}"></div>`;
      const chips = b.types.map((t) => `<span class="txchip ${esc(t)}">${{ VOTE: "Voto", ELECTION_CREATE: "Elección", ELECTION_CLOSE: "Cierre" }[t] || esc(t)}</span>`).join("");
      const isTip = i === blocks.length - 1;
      const fresh = prevMax >= 0 && b.index > prevMax ? " fresh" : "";
      return `${link}<button class="blk${S.badBlocks.has(b.index) ? " bad" : ""}${isTip ? " tip" : ""}${fresh}" data-index="${esc(b.index)}" aria-label="Bloque ${esc(b.index)}">
        ${isTip ? `<span class="tip-tag">Punta</span>` : ""}
        <div class="top"><span class="num">#${esc(b.index)}</span><span class="miner">${esc(b.miner)}</span></div>
        <div class="field"><span class="lbl">hash</span><span class="hash">${hashHtml(b.hash, 22)}</span></div>
        <div class="field"><span class="lbl">prev</span><span class="prev">${short(b.prev_hash, 22)}</span></div>
        <div class="txs">${chips}</div>
        <div class="meta"><span>${fmtTime(b.timestamp)}</span><span>${esc(b.tx_count)} tx · ${esc(b.zero_bits)} bits en 0</span></div></button>`;
    }).join("");
    S.seenMax = Math.max(-1, ...blocks.map((b) => b.index));
    strip.scrollTo({ left: strip.scrollWidth, behavior: prevMax >= 0 && !reducedMotion() ? "smooth" : "auto" });
  }
  const mem = await api("/api/mempool");
  const names = { VOTE: "Voto", ELECTION_CREATE: "Elección", ELECTION_CLOSE: "Cierre" };
  setHtml($("#mempool"), mem.length ? mem.map((m) =>
    `<div class="mem-item"><span class="txchip ${esc(m.type)}">${names[m.type] || esc(m.type)}</span>${esc(m.txid)}</div>`).join("")
    : `<p class="empty">No hay transacciones pendientes. Las nuevas esperan aquí hasta que un nodo mina un bloque.</p>`);
}

$("#chainStrip").addEventListener("click", async (ev) => {
  const el = ev.target.closest(".blk");
  if (!el) return;
  try {
    const b = await api(`/api/block/${el.dataset.index}`);
    const browserHash = await doubleSha256Hex(b.header);
    const hashOk = browserHash === b.hash;
    const merkleOk = b.recomputed_merkle === b.merkle_root;
    openDrawer(`Bloque #${b.index}`, `
      <div class="verdict">
        <span class="badge ${hashOk ? "ok" : "bad"}">${hashOk ? "Hash correcto" : "El hash no coincide"}</span>
        <span class="badge ${merkleOk ? "ok" : "bad"}">${merkleOk ? "Raíz de Merkle correcta" : "Merkle no corresponde a las tx"}</span>
      </div>
      <div class="kv">
        <div>Hash guardado</div><div>${hashHtml(b.hash, 64)}</div>
        <div>Recalculado en tu navegador</div><div>${hashHtml(browserHash, 64)} <span class="${hashOk ? "yes" : "no"}">${hashOk ? "coincide" : "no coincide"}</span></div>
        <div>Hash anterior</div><div>${esc(b.prev_hash)}</div>
        <div>Raíz de Merkle</div><div>${esc(b.merkle_root)}</div>
        <div>Objetivo (target)</div><div>${esc(b.target)}</div>
        <div>Nonce</div><div>${esc(Number(b.nonce).toLocaleString("es-MX"))}</div>
        <div>Fecha</div><div>${esc(new Date(b.timestamp).toLocaleString("es-MX"))}</div>
        <div>Minero</div><div>${esc(b.miner)}</div>
      </div>
      <h3>Encabezado que se hashea con SHA256(SHA256(·))</h3>
      <pre class="codeblock">${esc(b.header)}</pre>
      <h3>Transacciones (${esc(b.txs.length)})</h3>
      <pre class="codeblock">${esc(JSON.stringify(b.txs.map((t, i) => ({ txid: b.txids[i], ...t })), null, 2))}</pre>`);
  } catch (e) { toast(e.message, "bad"); }
});

async function validateChain(btn) {
  await withBusy(btn, async () => {
    const r = await api("/api/validate");
    showAudit($("#validateResult"), r.blocks, r.ok);
    toast(r.ok ? `Cadena íntegra: ${r.blocks.length} bloques verificados` : "Se encontraron bloques inválidos", r.ok ? "ok" : "bad");
  });
}
$("#btnValidate").addEventListener("click", (ev) => validateChain(ev.currentTarget));

function showAudit(target, report, ok) {
  S.badBlocks = new Set(report.filter((b) => !b.ok).map((b) => b.index));
  const bad = report.filter((b) => !b.ok);
  target.innerHTML = `<div class="result ${ok ? "ok" : "bad"}">
    <h3>${icon(ok ? "check" : "x")}${ok ? `Cadena íntegra: ${esc(report.length)} bloques verificados` : `${esc(bad.length)} bloque(s) inválido(s)`}</h3>
    <p class="muted">Se revisó el hash recalculado, la prueba de trabajo, el enlace con el bloque anterior, el ajuste de dificultad, la raíz de Merkle,
      las firmas ECDSA de las autoridades, la firma de anillo de cada voto y las reglas de la elección (padrón, doble voto, cierre).</p>
    ${bad.length ? `<table class="audit-table"><tr><th>Bloque</th><th>Hash</th><th>Problemas</th></tr>
      ${bad.map((b) => `<tr><td>#${esc(b.index)}</td><td class="mono">${short(b.hash, 14)}</td><td>${b.issues.map(esc).join("<br>")}</td></tr>`).join("")}</table>` : ""}
  </div>`;
  S.lastHeight = -1;
}

/* ========================================================== billeteras */
async function refreshWallets() {
  S.wallets = await api("/api/wallets");
  $("#walletList").innerHTML = S.wallets.length ? S.wallets.map((w) => `
    <article class="sheet wallet">
      <div class="head"><h3>${esc(w.name)}</h3><button class="secondary" data-file="${esc(w.name)}">Ver archivo cifrado</button></div>
      <div class="addr">${esc(w.address)}</div>
      <div class="k"><b>Firma (ECDSA)</b> ${short(w.sign_pub, 30)}</div>
      <div class="k"><b>Voto (anillo)</b> ${short(w.vote_pub, 30)}</div>
    </article>`).join("") : `<p class="empty">Aún no hay billeteras. Crea una o usa las de ejemplo.</p>`;

  const opts = S.wallets.map((w) => `<option value="${esc(w.name)}">${esc(w.name)}</option>`).join("");
  $$(".walletSelect").forEach((sel) => { const v = sel.value; sel.innerHTML = opts; if (v) sel.value = v; });
  const checked = new Set($$("#voterChecks input:checked").map((i) => i.value));
  $("#voterChecks").innerHTML = S.wallets.map((w) =>
    `<label><input type="checkbox" value="${esc(w.name)}" ${checked.has(w.name) ? "checked" : ""}> ${esc(w.name)}</label>`).join("");
  renderJourney();
}

$("#walletList").addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-file]");
  if (!b) return;
  try {
    const doc = await api(`/api/wallets/${encodeURIComponent(b.dataset.file)}/file`);
    openDrawer(`Archivo de ${b.dataset.file}`, `
      <p class="muted">Así se guarda en disco. Las claves privadas solo existen cifradas dentro de <code>cipher.ct</code>; los datos públicos van como AAD.</p>
      <pre class="codeblock">${esc(JSON.stringify(doc, null, 2))}</pre>`);
  } catch (e) { toast(e.message, "bad"); }
});

$("#formWallet").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  withBusy(f.querySelector("button"), async () => {
    const r = await api("/api/wallets", { name: f.name.value.trim(), password: f.password.value });
    toast(`Billetera ${r.wallet.name} creada`);
    f.reset();
    await refreshWallets();
  });
});

async function demoWallets(btn) {
  await withBusy(btn, async () => {
    const names = ["autoridad", "ana", "beto", "carla", "dani", "eva"];
    const t = toast("Creando billeteras de ejemplo…", "loading");
    let made = 0;
    for (const n of names) {
      try { await api("/api/wallets", { name: n, password: "demo-1234" }); made++; }
      catch { /* ya existía */ }
    }
    t.update(made ? `${made} billeteras creadas con la contraseña demo-1234` : "Las billeteras de ejemplo ya existían", "ok");
    await refreshWallets();
  });
}
$("#btnDemoWallets").addEventListener("click", (ev) => demoWallets(ev.currentTarget));

/* ========================================================== elecciones */
async function loadElections() {
  const r = await api("/api/elections");
  S.elections = r.elections;
  S.pending = r.pending;
  renderJourney();
}

async function refreshElections() {
  const pend = S.pending.map((p) => `<div class="sheet election"><div class="row"><span class="t">${esc(p.title)}</span><span class="badge warn">Pendiente</span></div>
    <div class="small">Se confirma cuando un nodo mine el siguiente bloque.</div></div>`).join("");
  setHtml($("#electionList"), pend + (S.elections.length ? S.elections.map((e) => `
    <button class="election${e.id === S.selectedElection ? " selected" : ""}" data-eid="${esc(e.id)}">
      <div class="row"><span class="t">${esc(e.title)}</span>
        ${e.closed ? `<span class="badge">Cerrada</span>` : `<span class="badge ok">Abierta</span>`}</div>
      <div class="turnout"><i style="transform:scaleX(${e.voters_count ? e.votes_cast / e.voters_count : 0})"></i></div>
      <div class="small">${esc(e.votes_cast)} de ${esc(e.voters_count)} votos · bloque #${esc(e.created_height)}</div>
    </button>`).join("") : (pend ? "" : `<p class="empty">No hay elecciones todavía. Publica la primera con el formulario.</p>`)));
  setHtml($("#forgeElection"), S.elections.map((e) => `<option value="${esc(e.id)}">${esc(e.title)}</option>`).join(""));
  if (S.selectedElection) await renderElectionDetail(false);
}

$("#electionList").addEventListener("click", async (ev) => {
  const c = ev.target.closest(".election[data-eid]");
  if (!c) return;
  S.selectedElection = c.dataset.eid;
  $$(".election").forEach((x) => x.classList.toggle("selected", x === c));
  await renderElectionDetail(true);
  $("#electionDetail").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
});

const CHECK = `<svg viewBox="0 0 24 24"><path d="m4 13 5 5L20 6"/></svg>`;

async function renderElectionDetail(full) {
  let e;
  try { e = await api(`/api/elections/${S.selectedElection}`); }
  catch { $("#electionDetail").innerHTML = ""; return; }
  const box = $("#electionDetail");
  if (!full && box.dataset.eid === e.id && box.dataset.closed === String(e.closed)) {     // refresco ligero: no borrar lo que el usuario escribe
    setHtml($("#elecProgress"), progressHtml(e));
    setHtml($("#elecKeyImages"), keyImagesHtml(e));
    return;
  }
  box.dataset.eid = e.id;
  box.dataset.closed = String(e.closed);
  const opts = S.wallets.map((w) => `<option value="${esc(w.name)}">${esc(w.name)}</option>`).join("");
  box.innerHTML = `
  <div class="sheet detail">
    <div class="detail-head"><h2>${esc(e.title)}</h2>${e.closed ? `<span class="badge">Cerrada en el bloque #${esc(e.closed_height)}</span>` : `<span class="badge ok">Abierta</span>`}</div>
    ${e.description ? `<p class="muted">${esc(e.description)}</p>` : ""}
    <div class="kv">
      <div>Participación</div><div id="elecProgress">${progressHtml(e)}</div>
      <div>ID de la elección</div><div>${esc(e.id)}</div>
      <div>Autoridad</div><div>${esc(e.authority_address)}</div>
    </div>
    <div id="elecResults">${resultsHtml(e)}</div>
    <div class="split">
      <div>
        <h3>Votar de forma anónima</h3>
        <form id="formVote">
          <div class="vote-options">${e.options.map((o, i) => `<label><input type="radio" name="choice" value="${i}" ${i === 0 ? "checked" : ""}><span class="box">${CHECK}</span>${esc(o)}</label>`).join("")}</div>
          <div class="row gap">
            <label class="grow">Billetera <select name="wallet">${opts}</select></label>
            <label class="grow">Contraseña <input name="password" type="password" required autocomplete="current-password" placeholder="Contraseña de la billetera"></label>
          </div>
          <div class="row gap wrap">
            <button type="submit" ${e.closed ? "disabled" : ""}>Firmar con anillo de ${esc(e.voters_count)} y votar</button>
            <button type="button" class="secondary" id="btnMyStatus">¿Ya voté?</button>
          </div>
        </form>
        <div id="voteResult" aria-live="polite"></div>
      </div>
      <div>
        <h3>Cerrar la elección</h3>
        <p class="muted">Solo la autoridad que la creó puede firmar el cierre. Después se publican los resultados.</p>
        <form id="formClose">
          <div class="row gap">
            <label class="grow">Billetera <select name="wallet">${opts}</select></label>
            <label class="grow">Contraseña <input name="password" type="password" required autocomplete="current-password" placeholder="Contraseña de la billetera"></label>
          </div>
          <button type="submit" class="danger" ${e.closed ? "disabled" : ""}>Firmar cierre (ECDSA)</button>
        </form>
      </div>
    </div>
    <h3 class="section-title">Padrón = anillo (${esc(e.voters.length)} claves públicas de voto)</h3>
    <div class="ring">${e.voters.map((v) => `<span title="${esc(v)}">${esc(v)}</span>`).join("")}</div>
    <h3 class="section-title">Imágenes de clave usadas (una por votante, no revelan quién)</h3>
    <div class="ring" id="elecKeyImages">${keyImagesHtml(e)}</div>
  </div>`;

  $("#formVote").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = ev.target;
    withBusy(f.querySelector("button[type=submit]"), async () => {
      let r;
      try {
        r = await api(`/api/elections/${encodeURIComponent(e.id)}/vote`, {
          wallet: f.wallet.value, password: f.password.value, choice: Number(f.choice.value),
        });
      } catch (err) {
        $("#voteResult").innerHTML = `<div class="result bad"><h3>${icon("x")}Voto rechazado</h3><p>${esc(err.message)}</p></div>`;
        throw err;
      } finally { f.password.value = ""; }
      toast("Voto firmado y enviado a la red");
      $("#voteResult").innerHTML = `<div class="result ok"><h3>${icon("check")}Voto aceptado, pendiente de minar</h3>
        <div class="kv"><div>Tu recibo (txid)</div><div>${esc(r.txid)}</div>
        <div>Imagen de clave</div><div>${esc(r.key_image)}</div>
        <div>Anonimato</div><div>1 de ${esc(r.ring_size)}</div></div>
        <p class="muted">Guarda el txid. Cuando se mine el bloque podrás comprobar su inclusión en Recibo de voto.</p>
        <button class="secondary" data-receipt="${esc(r.txid)}">Verificar este recibo</button></div>`;
      await tick(true);
    });
  });
  $("#btnMyStatus").addEventListener("click", (ev) => {
    const f = $("#formVote");
    withBusy(ev.currentTarget, async () => {
      const r = await api(`/api/elections/${encodeURIComponent(e.id)}/my-status`, { wallet: f.wallet.value, password: f.password.value });
      $("#voteResult").innerHTML = `<div class="result ${r.eligible ? "ok" : "bad"}">
        <h3>${!r.eligible ? "Esta billetera no está en el padrón" : r.voted ? "Ya votaste: está confirmado en la cadena" : r.pending ? "Tu voto está pendiente de minar" : "Aún no has votado"}</h3>
        <div class="kv"><div>Tu imagen de clave</div><div>${esc(r.key_image)}</div></div>
        <p class="muted">Se calcula con tu clave secreta y se busca en la cadena; nadie más puede asociarla contigo.</p></div>`;
    });
  });
  $("#formClose").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const f = ev.target;
    withBusy(f.querySelector("button"), async () => {
      await api(`/api/elections/${encodeURIComponent(e.id)}/close`, { wallet: f.wallet.value, password: f.password.value });
      toast("Cierre firmado. Se aplica cuando se mine el siguiente bloque.");
      f.password.value = "";
      await tick(true);
    });
  });
}

const progressHtml = (e) => `${esc(e.votes_cast)} de ${esc(e.voters_count)} votantes`;
const keyImagesHtml = (e) => e.key_images.length ? e.key_images.map((k) => `<span title="${esc(k)}">${esc(k)}</span>`).join("") : `<span>Ninguna todavía</span>`;
function resultsHtml(e) {
  if (!e.closed) return `<p class="muted">Los resultados se publican al cerrar la elección.</p>`;
  const total = e.tally.reduce((a, b) => a + b, 0) || 1;
  const max = Math.max(...e.tally);
  return `<h3 class="section-title">Resultados, calculados por cada nodo a partir de la cadena</h3><div class="bars">${e.options.map((o, i) => `
    <div class="bar${e.tally[i] === max && max > 0 ? " win" : ""}"><span class="name">${esc(o)}</span>
      <div class="track"><div class="fill" style="width:${(100 * e.tally[i] / total).toFixed(1)}%"></div></div>
      <span class="n">${esc(e.tally[i])}</span></div>`).join("")}</div>`;
}

$("#formElection").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const voters = $$("#voterChecks input:checked").map((i) => i.value);
  if (voters.length < 2) { toast("Selecciona al menos 2 votantes para formar el anillo", "bad"); return; }
  withBusy(f.querySelector("button[type=submit]"), async () => {
    const r = await api("/api/elections", {
      wallet: f.wallet.value, password: f.password.value, title: f.title.value,
      description: f.description.value,
      options: f.options.value.split("\n").map((s) => s.trim()).filter(Boolean),
      voter_wallets: voters,
    });
    S.selectedElection = r.election_id;
    f.password.value = "";
    toast("Elección firmada y difundida. Mina un bloque para confirmarla.");
    await tick(true);
  });
});

document.addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-receipt]");
  if (b) {
    showTab("receipt");
    $("#formReceipt").txid.value = b.dataset.receipt;
    $("#formReceipt").requestSubmit();
    return;
  }
  const g = ev.target.closest("[data-goto]");
  if (g) showTab(g.dataset.goto);
});

/* ============================================================== recibo */
$("#formReceipt").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const txid = ev.target.txid.value.trim();
  withBusy(ev.target.querySelector("button"), async () => {
    const out = $("#receiptResult");
    let r;
    try { r = await api(`/api/receipt/${txid}`); }
    catch (e) { out.innerHTML = `<div class="result bad"><h3>${icon("x")}${esc(e.message)}</h3><p class="muted">Si acabas de votar, mina un bloque y vuelve a verificar.</p></div>`; return; }
    // verificación independiente en el navegador
    let h = await sha256(concat(new Uint8Array([0]), hex2bytes(txid)));
    const steps = [["Hoja = SHA256(0x00 ‖ txid)", bytes2hex(h)]];
    for (const s of r.proof) {
      const sib = hex2bytes(s.hash);
      h = await sha256(s.side === "left" ? concat(new Uint8Array([1]), sib, h) : concat(new Uint8Array([1]), h, sib));
      steps.push([s.side === "left" ? "SHA256(0x01 ‖ hermano ‖ actual)" : "SHA256(0x01 ‖ actual ‖ hermano)", bytes2hex(h)]);
    }
    const ok = bytes2hex(h) === r.merkle_root;
    if (ok) { S.receiptOk = true; sessionStorage.setItem("vc-receipt", "1"); renderJourney(); }
    const tx = r.tx;
    out.innerHTML = `<div class="result ${ok ? "ok" : "bad"}">
      <h3>${icon(ok ? "check" : "x")}${ok ? "Tu transacción está en la cadena, verificado en tu navegador" : "La prueba no cierra"}</h3>
      <div class="kv">
        <div>Bloque</div><div>#${esc(r.block_index)} · ${esc(r.block_hash)}</div>
        <div>Confirmaciones</div><div>${esc(r.confirmations)}</div>
        <div>Tipo</div><div>${esc(tx.type)}${tx.type === "VOTE" ? ` · opción ${esc(tx.body.choice)}` : ""}</div>
      </div>
      <h3 class="section-title">Camino de Merkle: ${esc(r.proof.length)} pasos, O(log n)</h3>
      <ol class="path">
        ${steps.map(([k, v], i) => `<li style="--i:${i}"><b>${esc(k)}</b>${esc(v)}</li>`).join("")}
        <li class="root${ok ? "" : " bad"}" style="--i:${steps.length}"><b>Raíz de Merkle del bloque · ${ok ? "coincide" : "no coincide"}</b>${esc(r.merkle_root)}</li>
      </ol>
    </div>`;
    toast(ok ? "Recibo verificado: tu voto está incluido" : "La prueba de Merkle no coincide", ok ? "ok" : "bad");
  });
});

/* ============================================================== Shamir */
$("#formSplit").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  withBusy(f.querySelector("button"), async () => {
    const r = await api("/api/shamir/split", { wallet: f.wallet.value, password: f.password.value, t: Number(f.t.value), n: Number(f.n.value) });
    f.password.value = "";
    $("#shares").innerHTML = `<div class="result ok"><h3>${icon("check")}${esc(r.n)} partes; se necesitan ${esc(r.t)}</h3>
      <p class="muted">Entrega cada parte a un custodio distinto. Cada una lleva un checksum para detectar errores al copiarla.</p>
      ${r.shares.map((s, i) => `<div class="share" style="--i:${i}"><b>Custodio ${i + 1}</b>${esc(s)}</div>`).join("")}
      <button class="secondary" id="btnUseShares">Copiar ${esc(r.t)} partes al azar a la recuperación</button></div>`;
    $("#btnUseShares").onclick = () => {
      const pick = [...r.shares].sort(() => Math.random() - 0.5).slice(0, r.t);
      $("#formRecover").shares.value = pick.join("\n");
      toast(`Se copiaron ${r.t} partes elegidas al azar`);
    };
  });
});

$("#formRecover").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.target;
  withBusy(f.querySelector("button"), async () => {
    try {
      const r = await api("/api/shamir/recover", { name: f.name.value.trim(), password: f.password.value,
        shares: f.shares.value.split("\n").map((s) => s.trim()).filter(Boolean) });
      $("#recoverResult").innerHTML = `<div class="result ok"><h3>${icon("check")}Billetera reconstruida</h3>
        <div class="kv"><div>Nombre</div><div>${esc(r.wallet.name)}</div><div>Dirección</div><div>${esc(r.wallet.address)}</div></div>
        <p class="muted">La dirección coincide con la original: el secreto se reconstruyó bien y se volvió a cifrar con la nueva contraseña.</p></div>`;
      toast(`Billetera ${r.wallet.name} reconstruida`);
      f.password.value = "";
      await refreshWallets();
    } catch (e) {
      $("#recoverResult").innerHTML = `<div class="result bad"><h3>${icon("x")}${esc(e.message)}</h3></div>`;
    }
  });
});

/* ============================================================= ataques */
$("#tab-attacks").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-attack]");
  if (!b) return;
  const out = $("#attackResult");
  withBusy(b, async () => {
    const kind = b.dataset.attack;
    if (kind.startsWith("tamper")) {
      const idx = $("#tamperIndex").value;
      const r = await api("/api/attack/tamper", { mode: kind === "tamper-rehash" ? "rehash" : "data", index: idx ? Number(idx) : null });
      out.innerHTML = `<div class="result bad"><h3>${icon("x")}Bloque #${esc(r.index)} alterado: ${esc(r.what)}</h3>
        <p class="muted">Auditoría inmediata del nodo alterado:</p></div>`;
      const div = document.createElement("div");
      out.appendChild(div);
      showAudit(div, r.audit, r.audit.every((x) => x.ok));
      out.insertAdjacentHTML("beforeend", `<p class="muted">Los demás nodos no aceptan esta copia porque su validación falla. En la siguiente sincronización (≈ 3 s)
        este nodo descarta su copia y adopta la de la red. Míralo en Actividad.</p>`);
      toast(`Bloque #${r.index} alterado: la auditoría lo detecta`, "bad");
    } else if (kind === "forge") {
      const eid = $("#forgeElection").value;
      if (!eid) throw new Error("Primero crea y mina una elección");
      const r = await api("/api/attack/forge-vote", { election_id: eid });
      out.innerHTML = `<div class="result ${r.rejected ? "ok" : "bad"}"><h3>${icon(r.rejected ? "check" : "x")}${r.rejected ? "Voto falsificado rechazado" : "El voto falso fue aceptado"}</h3><p>${esc(r.reason)}</p>
        <p class="muted">El intruso firmó con un anillo que lo incluía a él; al verificar con el padrón publicado en la cadena, el círculo de desafíos no cierra.</p></div>`;
      toast(r.rejected ? "Voto falsificado rechazado" : "El voto falso fue aceptado", r.rejected ? "ok" : "bad");
    } else if (kind === "fakeblock") {
      const r = await api("/api/attack/fake-block", {});
      out.innerHTML = `<div class="result ${r.rejected ? "ok" : "bad"}"><h3>${icon(r.rejected ? "check" : "x")}${r.rejected ? "Bloque falso rechazado" : "El bloque falso fue aceptado"}</h3><p>${esc(r.reason)}</p></div>`;
      toast(r.rejected ? "Bloque sin prueba de trabajo rechazado" : "El bloque falso fue aceptado", r.rejected ? "ok" : "bad");
    } else if (kind === "repair") {
      const r = await api("/api/repair", {});
      out.innerHTML = `<div class="result ok"><h3>${icon("check")}Nodo reparado</h3><p>${esc(r.removed)} bloque(s) descartado(s); altura actual ${esc(r.height)}.</p>
        ${r.error ? `<p class="muted">Primer error encontrado: ${esc(r.error)}</p>` : ""}</div>`;
      toast("Nodo reparado con la cadena de sus pares");
    } else if (kind === "partition") {
      await partitionScenario(out);
    }
    await tick(true);
  });
});

async function partitionScenario(out) {
  const others = S.nodes.filter((u) => u !== S.active && S.status[u]);
  if (!others.length) throw new Error("Se necesitan al menos 2 nodos activos");
  const iso = others[others.length - 1];
  const log = [];
  const say = (m) => {
    log.push(m);
    out.innerHTML = `<div class="result"><h3>Escenario de partición</h3><ol class="steps-log">${log.map((x) => `<li>${x}</li>`).join("")}</ol></div>`;
  };
  say(`Se desconecta ${nodeName(iso)} de la red.`);
  await api("/api/network", { online: false }, iso);
  say(`${nodeName(iso)} mina 1 bloque en su lado de la partición…`);
  await api("/api/mine", {}, iso);
  say(`${nodeName(S.active)} mina 2 bloques en el lado mayoritario…`);
  await api("/api/mine", {}, S.active);
  await api("/api/mine", {}, S.active);
  const [a, b] = await Promise.all([api("/api/status", undefined, S.active), api("/api/status", undefined, iso)]);
  say(`Bifurcación: ${nodeName(S.active)} en altura ${esc(a.height)} (punta ${short(a.tip, 12)}) contra ${nodeName(iso)} en altura ${esc(b.height)} (punta ${short(b.tip, 12)}).`);
  say(`Se reconecta ${nodeName(iso)} y sincroniza…`);
  await api("/api/network", { online: true }, iso);
  await sleep(1500);
  await api("/api/sync", {}, iso);
  const c = await api("/api/status", undefined, iso);
  const same = c.tip === a.tip;
  say(`${nodeName(iso)} ahora tiene la punta ${short(c.tip, 12)}${same ? ", igual a la de la red" : " (aún sincronizando)"}: ` +
      `adoptó la cadena con más trabajo acumulado y su bloque huérfano se descartó. Si tenía transacciones válidas, regresan a pendientes.`);
  toast(same ? "Bifurcación resuelta: gana la cadena con más trabajo" : "El nodo aún se está sincronizando", same ? "ok" : "bad");
}

/* ======================================================= recorrido demo */
function renderJourney() {
  const anyVotes = S.elections.some((e) => e.votes_cast > 0);
  const anyClosed = S.elections.some((e) => e.closed);
  const steps = [
    ["Crear billeteras", "Al menos 2, con claves cifradas", S.wallets.length >= 2],
    ["Publicar una elección", "Firmada por la autoridad y minada", S.elections.length > 0],
    ["Emitir votos", "Firmas de anillo anónimas", anyVotes],
    ["Cerrar la elección", "Los nodos publican el conteo", anyClosed],
    ["Verificar un recibo", "Prueba de Merkle en tu navegador", S.receiptOk],
  ];
  const next = steps.findIndex((s) => !s[2]);
  setHtml($("#journey"), steps.map(([t, d, done], i) =>
    `<li class="${done ? "done" : i === next ? "next" : ""}"><span>${esc(t)}<small>${esc(d)}</small></span></li>`).join(""));
}

/* ============================================================== pestañas */
const TABS = {
  chain: "Cadena", wallets: "Billeteras", elections: "Elecciones",
  receipt: "Recibo de voto", shamir: "Respaldo Shamir", attacks: "Laboratorio de ataques",
};
function showTab(name) {
  if (S.tab === name) return;
  const swap = () => {
    $$("#tabs button").forEach((b) => { const on = b.dataset.tab === name; b.classList.toggle("active", on); b.setAttribute("aria-selected", on); });
    $$(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${name}`));
    S.tab = name;
    if (name === "elections") refreshElections().catch(() => {});
  };
  if (document.startViewTransition && !reducedMotion()) document.startViewTransition(swap);
  else swap();
  window.scrollTo({ top: 0 });
  tick(true);
}
$("#tabs").addEventListener("click", (ev) => { const b = ev.target.closest("button[data-tab]"); if (b) showTab(b.dataset.tab); });

/* ======================================================= panel lateral */
const drawer = $("#drawer");
function openDrawer(title, html) {
  $("#drawerTitle").textContent = title;
  $("#drawerBody").innerHTML = html;
  drawer.classList.remove("closing");
  if (!drawer.open) drawer.showModal();
  $("#drawerBody").scrollTop = 0;
}
function closeDrawer() {
  if (!drawer.open) return;
  if (reducedMotion()) { drawer.close(); return; }
  drawer.classList.add("closing");
  drawer.addEventListener("animationend", () => { drawer.classList.remove("closing"); drawer.close(); }, { once: true });
}
$("#drawerClose").addEventListener("click", closeDrawer);
drawer.addEventListener("cancel", (ev) => { ev.preventDefault(); closeDrawer(); });
drawer.addEventListener("click", (ev) => { if (ev.target === drawer) closeDrawer(); });   // clic en el fondo

/* =================================================== paleta de comandos */
const palette = $("#palette");
const norm = (s) => s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();
let palItems = [], palSel = 0;

function commands() {
  const st = S.status[S.active];
  const list = Object.entries(TABS).map(([k, label], i) => ({
    group: "Ir a", label, icon: { chain: "chain", wallets: "wallet", elections: "ballot", receipt: "receipt", shamir: "key", attacks: "shield" }[k],
    key: String(i + 1), run: () => showTab(k),
  }));
  S.nodes.filter((u) => S.status[u]).forEach((u) => {
    list.push({ group: "Red", label: `Minar un bloque en ${S.status[u].node_id}`, icon: "pick", run: () => mineOn(u) });
  });
  S.nodes.filter((u) => S.status[u] && u !== S.active).forEach((u) => {
    list.push({ group: "Red", label: `Operar desde ${S.status[u].node_id}`, icon: "chain", run: () => selectNode(u) });
  });
  if (st) list.push({ group: "Red", label: st.automine ? `Detener auto-minado en ${st.node_id}` : `Auto-minar en ${st.node_id}`, icon: "pick",
    run: async () => { await api("/api/automine", { on: !st.automine }); toast(st.automine ? "Auto-minado detenido" : "Auto-minado activado"); tick(true); } });
  list.push(
    { group: "Acciones", label: "Verificar cadena completa", icon: "shield", run: () => { showTab("chain"); validateChain(); } },
    { group: "Acciones", label: "Crear 6 billeteras de ejemplo", icon: "wallet", run: () => { showTab("wallets"); demoWallets(); } },
  );
  S.elections.forEach((e) => list.push({ group: "Elecciones", label: `Abrir «${e.title}»`, icon: "ballot",
    run: async () => { S.selectedElection = e.id; showTab("elections"); await renderElectionDetail(true); } }));
  return list;
}

function renderPalette() {
  const words = norm($("#paletteInput").value).split(/\s+/).filter(Boolean);   // cada palabra, en cualquier orden
  palItems = commands().filter((c) => { const hay = norm(`${c.group} ${c.label}`); return words.every((w) => hay.includes(w)); });
  palSel = Math.min(palSel, Math.max(0, palItems.length - 1));
  let group = "";
  $("#paletteList").innerHTML = palItems.length ? palItems.map((c, i) => {
    const head = c.group !== group ? `<li class="group" role="presentation">${esc(c.group)}</li>` : "";
    group = c.group;
    return `${head}<li class="opt" role="option" id="pal-${i}" data-i="${i}" aria-selected="${i === palSel}">${icon(c.icon)}<span>${esc(c.label)}</span>${c.key ? `<kbd>${c.key}</kbd>` : ""}</li>`;
  }).join("") : `<li class="none">No hay acciones que coincidan.</li>`;
  $("#paletteInput").setAttribute("aria-activedescendant", palItems.length ? `pal-${palSel}` : "");
  $(`#pal-${palSel}`)?.scrollIntoView({ block: "nearest" });
}
function openPalette() {
  $("#paletteInput").value = ""; palSel = 0; renderPalette();
  if (!palette.open) palette.showModal();
  $("#paletteInput").focus();
}
function runPalette(i) {
  const c = palItems[i];
  if (!c) return;
  palette.close();
  Promise.resolve(c.run()).catch((e) => toast(e.message, "bad"));
}
$("#btnPalette").addEventListener("click", openPalette);
$("#paletteInput").addEventListener("input", () => { palSel = 0; renderPalette(); });
$("#paletteInput").addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown") { ev.preventDefault(); palSel = (palSel + 1) % Math.max(1, palItems.length); renderPalette(); }
  else if (ev.key === "ArrowUp") { ev.preventDefault(); palSel = (palSel - 1 + palItems.length) % Math.max(1, palItems.length); renderPalette(); }
  else if (ev.key === "Enter") { ev.preventDefault(); runPalette(palSel); }
});
$("#paletteList").addEventListener("click", (ev) => { const o = ev.target.closest(".opt"); if (o) runPalette(Number(o.dataset.i)); });
$("#paletteList").addEventListener("mousemove", (ev) => {
  const o = ev.target.closest(".opt");
  if (o && Number(o.dataset.i) !== palSel) { palSel = Number(o.dataset.i); renderPalette(); }
});
palette.addEventListener("click", (ev) => { if (ev.target === palette) palette.close(); });

const typing = (el) => el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
document.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    palette.open ? palette.close() : openPalette();
    return;
  }
  if (palette.open || drawer.open || typing(document.activeElement) || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.key === "/") { ev.preventDefault(); openPalette(); }
  const n = Number(ev.key);
  if (n >= 1 && n <= 6) showTab(Object.keys(TABS)[n - 1]);
});

/* ============================================================== ciclo */
let ticking = false;
async function tick(force = false) {
  if (ticking && !force) return;
  ticking = true;
  try {
    await refreshNodes();
    await refreshEvents();
    await loadElections();
    if (S.tab === "chain") await refreshChain(force);
    if (S.tab === "elections" || S.tab === "attacks") await refreshElections();
  } catch (e) { console.warn(e); }
  finally { ticking = false; }
}

(async function init() {
  renderJourney();
  await refreshWallets().catch(() => {});
  await tick(true);
  // sondeo cada 2 s, en pausa mientras la pestaña del navegador está oculta
  setInterval(() => { if (!document.hidden) tick(false); }, 2000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(true); });
})();
