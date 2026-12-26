"use strict";
/* Interface DIGITALIS (JavaScript natif). Tout contenu issu des journaux est inséré via textContent :
   jamais d'innerHTML avec des données non fiables. */

const root = document.getElementById("app");
const state = { token: null, user: null, view: "overview", current: null };
const SEV_FR = { critical: "Critique", error: "Élevée", warning: "Moyenne", info: "Faible", unknown: "Inconnue" };
const CONF_FR = { low: "faible", medium: "moyenne", high: "élevée" };

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const badge = (sev, text) => h("span", { class: "badge b-" + sev }, text || SEV_FR[sev] || sev);
const fmtDate = (s) => (s ? new Date(s).toLocaleString("fr-FR", { timeZone: "UTC" }) + " UTC" : "—");

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers.Authorization = "Bearer " + state.token;
  let body = opts.body;
  if (body && !(body instanceof FormData)) { headers["Content-Type"] = "application/json"; body = JSON.stringify(body); }
  const res = await fetch("/api" + path, { method: opts.method || "GET", headers, body });
  if (opts.raw) return res;
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && state.token) { state.token = null; render(); }
    throw new Error((data && data.error && data.error.message) || "Erreur " + res.status);
  }
  return data;
}

function flash(container, kind, text) {
  container.querySelectorAll(".msg").forEach((n) => n.remove());
  container.prepend(h("div", { class: "msg " + kind }, text));
}

/* ------------------------------------------------------------------ connexion */
let confirmToken = new URLSearchParams(location.search).get("confirm");

function renderAuth() {
  let mode = "login";
  const box = h("main", { class: "auth-page" });
  const demoOut = h("div", { class: "demo-out" });
  const demoBtn = h("button", { type: "button", class: "demo-btn", onclick: async () => {
    demoBtn.disabled = true;
    try {
      const r = await api("/demo/report");
      demoOut.replaceChildren(h("p", { class: "mut small" }, "Exemple fictif d'un PC Windows, analysé par les règles (sans IA)."),
        healthCard(r), plainCard(r), timelineCard(r));
      demoOut.scrollIntoView({ behavior: "smooth" });
    } catch (e) { flash(demoOut, "err", e.message); }
    demoBtn.disabled = false;
  } }, "▶ Voir une démonstration sans compte");
  const draw = () => {
    const login = mode === "login";
    const pw = h("input", { type: "password", id: "pw", class: "auth-input", autocomplete: login ? "current-password" : "new-password" });
    const eye = h("button", { type: "button", class: "eye", "aria-label": "Afficher ou masquer le mot de passe",
      onclick: () => { pw.type = pw.type === "password" ? "text" : "password"; } }, "👁");
    box.replaceChildren(
      h("h1", { class: "auth-brand" }, h("span", { class: "gold" }, "DIGI"), h("span", { class: "blue" }, "TALIS")),
      h("p", { class: "auth-tag" }, "Votre PC, expliqué simplement."),
      h("form", { class: "auth-card", onsubmit: submit },
        h("h2", {}, login ? "Connexion" : "Créer un compte"),
        h("label", { class: "auth-label", for: "email" }, "Adresse e-mail"),
        h("input", { type: "email", id: "email", class: "auth-input", placeholder: "vous@exemple.com", autocomplete: "username", required: true }),
        h("label", { class: "auth-label", for: "pw" }, "Mot de passe" + (login ? "" : " (10 caractères min.)")),
        h("div", { class: "auth-password" }, pw, eye),
        h("button", { type: "submit", class: "auth-btn" }, login ? "Se connecter" : "Créer le compte")),
      h("p", { class: "auth-switch" }, login ? "Pas encore de compte ? " : "Déjà un compte ? ",
        h("button", { type: "button", onclick: () => { mode = login ? "register" : "login"; draw(); } },
          login ? "Créer un compte" : "Se connecter")),
      demoBtn, demoOut,
      h("footer", { class: "legal-links" }, h("a", { href: "/mentions-legales" }, "Mentions légales"), " · ",
        h("a", { href: "/confidentialite" }, "Confidentialité")));
  };
  const submit = async (ev) => {
    ev.preventDefault();
    const email = box.querySelector("#email").value, password = box.querySelector("#pw").value;
    try {
      if (mode === "register") {
        const reg = await api("/auth/register", { method: "POST", body: { email, password } });
        if (reg.confirmation_required) {
          mode = "login"; draw();
          return flash(box.querySelector(".auth-card"), "ok", "E-mail envoyé. Ouvrez le lien reçu pour activer votre compte (regardez aussi les spams).");
        }
      }
      if (confirmToken) {
        await api("/auth/confirm", { method: "POST", body: { token: confirmToken, password } });
        confirmToken = null; history.replaceState(null, "", "/");
      }
      const r = await api("/auth/login", { method: "POST", body: { email, password } });
      state.token = r.access_token; state.user = r.user;
      state.user.ai_available = (await api("/me")).ai_available;
      state.view = "overview"; render();
    } catch (e) { flash(box.querySelector(".auth-card"), "err", e.message); }
  };
  draw();
  root.replaceChildren(box);
  if (confirmToken) flash(box.querySelector(".auth-card"), "info", "Dernière étape : saisissez votre e-mail et votre mot de passe, puis touchez « Se connecter » pour activer le compte.");
}

/* ------------------------------------------------------------------ cadre */
function renderShell(content) {
  const items = [["overview", "Vue générale"], ["new", "Nouvelle analyse"], ["history", "Historique"],
    ["library", "Bibliothèque"], ["collectors", "Systèmes & collecteurs"]];
  const nav = h("nav", {}, h("h1", {}, h("span", { class: "gold" }, "DIGI"), h("span", { class: "blue" }, "TALIS")), h("small", {}, "Diagnostic de PC"),
    items.map(([id, label]) => h("button", { class: state.view === id ? "active" : "", onclick: () => go(id) }, label)),
    h("a", { href: "/architecture", target: "_blank", class: "nav-link" }, "Architecture"),
    h("div", { class: "who" }, state.user.email, h("br"), "Rôle : " + state.user.role,
      h("br"), h("button", { class: "btn sec small", style: "margin-top:8px;width:auto", onclick: () => { state.token = null; state.user = null; render(); } }, "Déconnexion")));
  root.replaceChildren(h("div", { class: "layout" }, nav, h("main", {}, content)));
}
function go(view, current) { state.view = view; state.current = current || null; render(); }

async function render() {
  if (!state.token) return renderAuth();
  const content = h("div", {});
  renderShell(content);
  try {
    if (state.view === "overview") await viewOverview(content);
    else if (state.view === "new") viewNew(content);
    else if (state.view === "history") await viewHistory(content);
    else if (state.view === "report") await viewReport(content);
    else if (state.view === "library") await viewLibrary(content);
    else if (state.view === "collectors") await viewCollectors(content);
  } catch (e) { flash(content, "err", e.message); }
}

/* ------------------------------------------------------------------ vues */
async function viewOverview(c) {
  const hist = await api("/diagnostics");
  const count = (f) => hist.filter(f).length;
  c.append(h("h2", {}, "Espace de diagnostic / Vue générale"),
    h("p", { class: "sub" }, "Analyse locale prioritaire • Données sensibles masquées • Captures ponctuelles (pas de supervision temps réel)"),
    h("div", { class: "grid" },
      h("div", { class: "card stat" }, "Diagnostics", h("b", {}, count(() => true))),
      h("div", { class: "card stat rose" }, "Incidents élevés", h("b", {}, count((d) => d.severity === "critical" || d.severity === "error"))),
      h("div", { class: "card stat amber" }, "Avertissements", h("b", {}, count((d) => d.severity === "warning"))),
      h("div", { class: "card stat green" }, "Sans incident", h("b", {}, count((d) => d.severity === "info")))),
    h("div", { class: "card" }, h("b", {}, "Activité récente"), historyTable(hist.slice(0, 5))));
}

function historyTable(rows) {
  if (!rows.length) return h("p", { class: "mut" }, "Aucun diagnostic pour l'instant.");
  return h("table", {}, h("thead", {}, h("tr", {}, ["Date", "Système", "Gravité", "Résumé"].map((t) => h("th", {}, t)))),
    h("tbody", {}, rows.map((d) => h("tr", { class: "click", onclick: () => go("report", d.id) },
      h("td", {}, fmtDate(d.created_at)), h("td", {}, d.os_family), h("td", {}, badge(d.severity)), h("td", {}, d.summary.slice(0, 110))))));
}

async function viewHistory(c) {
  const sel = h("select", { onchange: async () => {
    const rows = await api("/diagnostics" + (sel.value ? "?severity=" + sel.value : ""));
    holder.replaceChildren(historyTable(rows));
  } }, h("option", { value: "" }, "Toutes gravités"), ["critical", "error", "warning", "info"].map((s) => h("option", { value: s }, SEV_FR[s])));
  const holder = h("div", {}, historyTable(await api("/diagnostics")));
  c.append(h("h2", {}, "Historique"), h("p", { class: "sub" }, "Retrouvez, filtrez et exportez vos diagnostics."), h("div", { class: "card" }, sel, holder));
}

function viewNew(c) {
  const file = h("input", { type: "file", accept: ".log,.txt,.json,.jsonl,.xml,.evtx" });
  const paste = h("textarea", { placeholder: "Ou collez un extrait de journal ici…\nex. 2026-12-18 09:42:11 ERROR service timeout" });
  const osSel = h("select", {}, h("option", { value: "" }, "Détection automatique"), h("option", { value: "windows" }, "Windows"), h("option", { value: "linux" }, "Linux"));
  const consent = h("input", { type: "checkbox", id: "ai" });
  if (!state.user.ai_available) consent.disabled = true;
  const btn = h("button", { class: "btn", onclick: run }, "Lancer le diagnostic");
  const demo = h("button", { class: "btn sec", onclick: async () => {
    try {
      const res = await api("/demo/sample", { raw: true });
      if (!res.ok) throw new Error("Exemple indisponible.");
      paste.value = await res.text(); osSel.value = "windows"; file.value = "";
      run();
    } catch (e) { flash(c, "err", e.message); }
  } }, "▶ Essayer avec un exemple");
  async function run() {
    btn.disabled = demo.disabled = true; btn.textContent = "Analyse en cours…";
    try {
      let imp;
      if (file.files[0]) {
        const fd = new FormData(); fd.append("file", file.files[0]); if (osSel.value) fd.append("os_hint", osSel.value);
        imp = await api("/log-imports", { method: "POST", body: fd });
      } else if (paste.value.trim()) {
        imp = await api("/log-imports", { method: "POST", body: { content: paste.value, source: "paste", os_hint: osSel.value || null } });
      } else throw new Error("Fournissez un fichier ou collez un extrait.");
      const job = await api("/diagnostics", {
  method: "POST",
  body: { import_id: imp.import_id, ai_consent: consent.checked }
});

let status = "pending";
let resultId = null;
while (status === "pending" || status === "running") {
  await new Promise(r => setTimeout(r, 2000));
  const jobStatus = await api(`/jobs/${job.job_id}`);
  status = jobStatus.status;
  resultId = jobStatus.result_id;
}

if (status === "done") {
  go("report", resultId);
} else {
  throw new Error("Échec du diagnostic");
}
    } catch (e) { flash(c, "err", e.message); btn.disabled = demo.disabled = false; btn.textContent = "Lancer le diagnostic"; }
  }
  c.append(h("h2", {}, "Espace de diagnostic / Nouvelle analyse"),
    h("p", { class: "sub" }, "Formats : journalctl JSON/JSONL, export Windows XML/JSON, journaux texte (syslog, auth.log…). EVTX binaire : exportez d'abord en XML/JSON."),
    h("div", { class: "card" }, h("div", { class: "drop" }, "Déposer un fichier ou parcourir…", h("br"), file),
      h("label", {}, "Système"), osSel, h("label", {}, "Extrait de journal"), paste),
    h("div", { class: "card" }, h("b", {}, "Options de diagnostic"),
      h("p", { class: "small mut" }, "Masquage des secrets : actif (non désactivable). Aucune commande n'est jamais exécutée par DIGITALIS."),
      h("label", { style: "display:flex;gap:8px;align-items:flex-start;color:var(--text)" }, consent,
        h("span", {}, "Autoriser une explication par IA externe (contexte minimal et expurgé).",
          h("br"), h("span", { class: "mut small" }, state.user.ai_available ? "Désactivé par défaut : sans consentement, rien n'est transmis." : "Service IA non configuré sur ce serveur : mode règles uniquement."))),
      h("div", { class: "row", style: "margin-top:14px" }, btn, demo)));
}

const PENALTY = { critical: 30, error: 15, warning: 5 };

function healthCard(r) {
  const score = Math.max(0, 100 - r.hypotheses.reduce((n, hy) => n + (PENALTY[hy.severity] || 0), 0));
  const [level, label] = score >= 80 ? ["green", "Bon état"] : score >= 50 ? ["amber", "À surveiller"] : ["rose", "Intervention conseillée"];
  return h("div", { class: "card health " + level },
    h("div", { class: "mut small" }, "SCORE DE SANTÉ (indicatif)"),
    h("div", { class: "score" }, score, h("small", {}, " / 100")),
    h("b", {}, label),
    h("div", { class: "gauge" }, h("i", { style: "width:" + score + "%" })),
    h("p", { class: "small mut" }, "Calculé d'après les journaux fournis : 30 points retirés par problème critique, 15 par problème élevé, 5 par problème moyen."));
}

const PLAIN = {
  "LNX-OOM": [
    "L'ordinateur a manqué de mémoire et a fermé un programme.",
    "Fermez les programmes inutiles. Si cela revient, demandez à un technicien d'ajouter de la mémoire."
  ],
  "LNX-DISK-FULL": [
    "Le disque est plein.",
    "Libérez de la place en supprimant ou déplaçant de gros fichiers inutiles."
  ],
  "LNX-FS-RO": [
    "Le disque a un problème : il ne permet plus d'enregistrer.",
    "Sauvegardez vos fichiers importants maintenant et appelez un technicien."
  ],
  "LNX-IO-ERR": [
    "L'ordinateur a du mal à lire ou écrire sur le disque.",
    "Sauvegardez vos fichiers et faites vérifier le disque et son câble."
  ],
  "LNX-SVC-TIMEOUT": [
    "Un programme de fond a mis trop de temps à démarrer ou à s'arrêter.",
    "Regardez les messages de ce programme pour savoir ce qui le bloque."
  ],
  "LNX-SVC-FAIL": [
    "Un programme de fond s'est arrêté avec une erreur.",
    "Consultez ses messages avant de le relancer."
  ],
  "LNX-SEGV": [
    "Un programme a planté.",
    "Mettez-le à jour. S'il plante encore, faites vérifier la mémoire."
  ],
  "LNX-DNS": [
    "L'ordinateur n'arrive pas à trouver des adresses Internet.",
    "Vérifiez la connexion et la box, puis les réglages DNS."
  ],
  "LNX-SSH-BRUTE": [
    "Plusieurs tentatives de connexion ont échoué.",
    "Si ce n'est pas vous, changez le mot de passe et prévenez un technicien."
  ],
  "LNX-PERM": [
    "Un programme n'a pas l'autorisation de faire ce qu'il demande.",
    "Vérifiez les droits avec un technicien, sans tout ouvrir à tout le monde."
  ],
  "WIN-1000": [
    "Un logiciel s'est fermé brutalement.",
    "Mettez ce logiciel à jour ou réinstallez-le."
  ],
  "WIN-1002": [
    "Un logiciel s'est figé et ne répondait plus.",
    "Fermez les programmes inutiles et mettez ce logiciel à jour."
  ],
  "WIN-SCM-FAIL": [
    "Un programme de fond de Windows s'est arrêté ou n'a pas démarré.",
    "Vérifiez l'état de ce service avant de le redémarrer."
  ],
  "WIN-41": [
    "L'ordinateur a redémarré sans s'éteindre correctement.",
    "Vérifiez le courant, la batterie et le chargeur, et que l'appareil ne chauffe pas."
  ],
  "WIN-6008": [
    "La dernière extinction n'était pas prévue.",
    "Vérifiez l'alimentation électrique."
  ],
  "WIN-DISK": [
    "Le disque présente des erreurs.",
    "Sauvegardez vos fichiers maintenant et faites vérifier le disque."
  ],
  "WIN-DNS": [
    "L'ordinateur n'a pas réussi à trouver une adresse Internet.",
    "Vérifiez la connexion, puis redémarrez la box."
  ],
  "WIN-4625": [
    "Plusieurs mots de passe incorrects ont été saisis.",
    "Si ce n'est pas vous, changez le mot de passe et prévenez un technicien."
  ],
  "GEN-TIMEOUT": [
    "Une opération a pris trop de temps.",
    "Vérifiez que le service concerné et le réseau fonctionnent."
  ],
  "GEN-CONN-REFUSED": [
    "Une connexion a été refusée.",
    "Vérifiez que le service visé est démarré et que le pare-feu ne le bloque pas."
  ]
};

function plainCard(r) {
  const items = r.hypotheses.map((hy) => PLAIN[hy.rule_code]).filter(Boolean).slice(0, 3);
  if (!items.length) return "";
  const text = items.map((x, i) => `Problème ${i + 1}. ${x[0]} Que faire ? ${x[1]}`).join(" ");
  const read = h("button", { class: "btn sec", onclick: () => {
    if (speechSynthesis.speaking) return speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text); u.lang = "fr-FR"; speechSynthesis.speak(u);
  } }, "🔊 Écouter");
  return h("div", { class: "card" }, h("b", {}, "En clair"),
    h("ol", {}, items.map((x) => h("li", { style: "margin-bottom:10px" }, x[0], h("br"), h("span", { class: "mut" }, "Que faire : " + x[1])))),
    "speechSynthesis" in window ? read : null);
}

function timelineCard(r) {
  const seen = new Map();
  r.hypotheses.forEach((hy) => hy.evidence.forEach((e) => {
    if (e.timestamp_utc && !seen.has(e.event_id)) seen.set(e.event_id, { e, title: hy.title, severity: hy.severity });
  }));
  const items = [...seen.values()].sort((a, b) => Date.parse(a.e.timestamp_utc) - Date.parse(b.e.timestamp_utc));
  if (!items.length) return "";
  return h("div", { class: "card" }, h("b", {}, "Chronologie de l'incident"),
    h("p", { class: "small mut" }, "Du plus ancien au plus récent. L'ordre seul ne prouve pas la cause."),
    h("ol", { class: "timeline" }, items.map((x) => h("li", { class: "t-" + x.severity },
      h("div", { class: "small mut" }, fmtDate(x.e.timestamp_utc)), h("div", {}, x.title + " "), badge(x.severity)))));
}

async function viewReport(c) {
  const r = await api("/diagnostics/" + state.current);
  c.append(h("div", { class: "row" }, h("button", { class: "btn sec", onclick: () => go("history") }, "← Historique")),
    h("div", { class: "card sev-" + r.severity },
      h("div", { class: "mut small" }, "INCIDENT • GRAVITÉ ", badge(r.severity)),
      h("h2", {}, r.status === "no_match" ? "Aucune signature connue" : r.hypotheses[0].title),
      h("p", {}, r.summary), h("p", { class: "small mut" }, `${r.events_analyzed} événements • ${r.os_family} • règles ${r.ruleset_version} • ${fmtDate(r.created_at)}`)));
  c.append(healthCard(r), plainCard(r));
  if (state.user.ai_available) c.append(askCard(r));
  c.append(timelineCard(r));
  if (r.ai_note) c.append(h("div", { class: "msg info" }, r.ai_note + " — diagnostic par règles affiché."));
  if (r.ai_explanation) c.append(h("div", { class: "card" }, h("b", {}, "Explication IA (à vérifier) "), h("p", {}, r.ai_explanation.summary),
    h("p", { class: "small mut" }, r.ai_explanation.notice)));
  r.hypotheses.forEach((hy, i) => c.append(hypothesisCard(hy, i)));
  c.append(h("div", { class: "card" }, h("b", {}, "Limites"), h("ul", { class: "limits" }, r.limitations.map((l) => h("li", {}, l)))),
    h("div", { class: "row" }, ["pdf", "csv", "md", "json"].map((f) =>
      h("button", { class: "btn sec", onclick: () => download(r.id, f) }, "Exporter " + f.toUpperCase()))));
}

function askCard(r) {
  const input = h("input", { type: "text", maxlength: "300", placeholder: "Ex. : est-ce grave ?", "aria-label": "Votre question" });
  const consent = h("input", { type: "checkbox" });
  const out = h("div", { "aria-live": "polite" });
  const send = h("button", { type: "submit", class: "btn" }, "Demander");
  const submit = async (ev) => {
    if (ev) ev.preventDefault();
    const question = input.value.trim();
    if (!question) return flash(out, "err", "Écrivez votre question.");
    if (!consent.checked) return flash(out, "err", "Cochez la case pour autoriser l'envoi à l'IA.");
    send.disabled = true; send.textContent = "L'IA réfléchit…";
    try {
      const res = await api(`/diagnostics/${r.id}/ask`, { method: "POST", body: { question, ai_consent: true } });
      out.prepend(h("div", { class: "qa" }, h("b", {}, question), h("p", {}, res.answer)));
      out.querySelectorAll(".msg").forEach((n) => n.remove());
      input.value = "";
    } catch (e) { flash(out, "err", e.message); }
    send.disabled = false; send.textContent = "Demander";
  };
  return h("div", { class: "card ask" }, h("b", {}, "Posez une question à l'IA"),
    h("div", { class: "row chips" }, ["Est-ce grave ?", "Que faire en premier ?", "Mes fichiers sont-ils en danger ?"].map((q) =>
      h("button", { type: "button", class: "btn sec", onclick: () => { input.value = q; submit(); } }, q))),
    h("form", { class: "ask-form", onsubmit: submit }, input, send),
    h("label", { class: "ask-consent" }, consent, "J'autorise l'envoi de ma question et d'extraits masqués des journaux à l'IA."),
    out, h("p", { class: "small mut" }, "Réponse générée par IA : à vérifier."));
}

function hypothesisCard(hy, i) {
  const card = h("div", { class: "card sev-" + hy.severity },
    h("div", { class: "row" }, h("b", {}, `${i + 1}. ${hy.title}`), badge(hy.severity), hy.kind === "lead_to_verify" ? h("span", { class: "badge b-warning" }, "piste à vérifier") : null),
    h("p", {}, hy.cause),
    h("p", { class: "small" }, "Confiance indicative : ", h("b", {}, CONF_FR[hy.confidence]), " — ", hy.confidence_reason, ". ",
      h("span", { class: "mut" }, "(Évaluation qualitative, non calibrée.)")),
    h("details", { open: true }, h("summary", {}, `Preuves (${hy.evidence.length})`),
      h("table", {}, h("thead", {}, h("tr", {}, ["Horodatage", "Source", "Code", "Message", "event_id"].map((t) => h("th", {}, t)))),
        h("tbody", {}, hy.evidence.map((e) => h("tr", {}, h("td", {}, fmtDate(e.timestamp_utc)), h("td", {}, e.provider || "?"), h("td", {}, e.event_code || "—"),
          h("td", {}, e.message_redacted.slice(0, 240)), h("td", {}, h("code", {}, e.event_id.slice(0, 8)))))))),
    hy.context.length ? h("details", {}, h("summary", {}, `Événements proches avant (corrélation temporelle, pas une preuve de causalité) — ${hy.context.length}`),
      h("table", {}, h("tbody", {}, hy.context.map((e) => h("tr", {}, h("td", {}, fmtDate(e.timestamp_utc)), h("td", {}, e.provider || "?"), h("td", {}, e.message_redacted.slice(0, 200))))))) : null,
    hy.checks.length ? h("details", {}, h("summary", {}, "Étapes de vérification (non destructives)"), h("ul", {}, hy.checks.map((x) => h("li", {}, x)))) : null);
  hy.remediations.forEach((rem) => card.append(remediationBlock(rem)));
  return card;
}

function remediationBlock(rem) {
  const box = h("div", { class: "card", style: "background:var(--panel2)" });
  const draw = () => {
    box.replaceChildren(h("div", { class: "row" }, h("b", {}, "Résolution guidée : " + rem.title), badge(rem.risk, "risque " + rem.risk),
      rem.admin ? h("span", { class: "badge b-medium" }, "droits admin requis") : null),
      h("ol", {}, rem.steps.map((s) => h("li", {}, s))), h("pre", {}, rem.command),
      h("p", { class: "small mut" }, "Retour arrière : " + rem.rollback),
      h("p", { class: "small mut" }, "DIGITALIS n'exécute pas cette commande : copiez-la et lancez-la vous-même, puis ré-importez les journaux."),
      rem.decision ? h("p", {}, "Décision enregistrée : ", h("b", {}, rem.decision === "accept" ? "acceptée" : "refusée"))
        : h("div", { class: "row" },
          h("button", { class: "btn warn", onclick: () => decide("accept") }, "Valider cette action"),
          h("button", { class: "btn danger", onclick: () => decide("refuse") }, "Refuser")));
  };
  async function decide(decision) {
    let confirm_risk = false;
    if (decision === "accept" && rem.risk === "medium") {
      confirm_risk = window.confirm("Action à risque moyen.\n\nCommande : " + rem.command + "\nRetour arrière : " + rem.rollback + "\n\nConfirmer la validation ?");
      if (!confirm_risk) return;
    }
    try {
      await api(`/remediations/${rem.remediation_id}/approval`, { method: "POST", body: { decision, confirm_risk } });
      rem.decision = decision; draw();
    } catch (e) { flash(box, "err", e.message); }
  }
  draw();
  return box;
}

async function download(id, fmt) {
  const rep = await api(`/reports/${id}/export?format=${fmt}`, { raw: true });
  if (!rep.ok) return alert("Export impossible (" + rep.status + ").");
  const url = URL.createObjectURL(await rep.blob());
  const a = h("a", { href: url, download: `digitalis-${id.slice(0, 8)}.${fmt}` });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}

async function viewLibrary(c) {
  const lib = await api("/rules");
  c.append(h("h2", {}, "Bibliothèque de signatures"), h("p", { class: "sub" }, `Jeu de règles ${lib.ruleset_version} — ${lib.rules.length} signatures versionnées`),
    h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, ["Code", "Signature", "OS", "Gravité"].map((t) => h("th", {}, t)))),
      h("tbody", {}, lib.rules.map((r) => h("tr", {}, h("td", {}, h("code", {}, r.code)), h("td", {}, r.title, h("div", { class: "small mut" }, r.cause)),
        h("td", {}, r.os.join(", ")), h("td", {}, badge(r.severity))))))));
}

async function viewCollectors(c) {
  const list = await api("/collectors");
  const out = h("div", {});
  c.append(h("h2", {}, "Systèmes & collecteurs"), h("p", { class: "sub" }, "Le collecteur local lit les journaux en lecture seule avec vos droits, masque les secrets puis envoie après votre accord."),
    h("div", { class: "card" }, h("b", {}, "Associer un collecteur"),
      h("p", { class: "small mut" }, "Génère un jeton de paire valable 1 h, limité à l'envoi de journaux."),
      h("button", { class: "btn", onclick: async () => {
        const r = await api("/collectors/pair", { method: "POST" });
        out.replaceChildren(h("pre", {}, `python collector/collector.py collect --source system --limit 200 \\\n  --send ${location.origin} --token ${r.collector_token}`),
          h("p", { class: "small mut" }, "Ce jeton ne permet ni de lire vos diagnostics ni de les modifier."));
      } }, "Générer la commande"), out),
    h("div", { class: "card" }, h("b", {}, "Collecteurs connus"), list.length ?
      h("table", {}, h("thead", {}, h("tr", {}, ["Hôte", "OS", "Version", "Dernier contact"].map((t) => h("th", {}, t)))),
        h("tbody", {}, list.map((x) => h("tr", {}, h("td", {}, x.hostname), h("td", {}, x.os_family || "?"), h("td", {}, x.version), h("td", {}, fmtDate(x.last_seen))))))
      : h("p", { class: "mut" }, "Aucun collecteur associé.")));
}

render();
