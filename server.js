// WebOS-Server: Konten mit Freigabe, Nachrichten, Admin-Funktionen, Passwort-Reset per Einmal-Code.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
let webpush = null;
try { webpush = require("web-push"); }
catch(e) { console.log("web-push fehlt: Push-Benachrichtigungen sind aus (npm install ausführen)."); }

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_FILE || path.join(__dirname, "data.json");
const PUBLIC = path.join(__dirname, "public");
const ORIGIN = process.env.ALLOWED_ORIGIN || "";
const ADMIN = (process.env.ADMIN_USER || "").toLowerCase(); // kommt aus einem Codespaces-Secret, nicht aus dem Code
const MAX_BODY = 2 * 1024 * 1024;
const SESSION_DAYS = 30;
const USER_RE = /^[a-z0-9_-]{2,20}$/;

let db = {users: {}, sessions: {}, messages: {}, resets: {}};
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA, "utf8"))); } catch(e) { /* erster Start */ }

function save(){
  const tmp = DATA + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA);
}
function hashPw(pw, salt){
  return new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, 64, (err, key) => err ? reject(err) : resolve(key.toString("hex"))));
}
async function checkPw(pw, u){
  const h = await hashPw(pw, u.salt);
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash));
}
const sha = s => crypto.createHash("sha256").update(s).digest("hex");

function send(res, code, obj){
  const h = {"Content-Type": "application/json", "Cache-Control": "no-store"};
  if (ORIGIN){
    h["Access-Control-Allow-Origin"] = ORIGIN;
    h["Access-Control-Allow-Headers"] = "Content-Type, Authorization";
    h["Access-Control-Allow-Methods"] = "GET, PUT, POST, OPTIONS";
  }
  res.writeHead(code, h);
  res.end(code === 204 ? "" : JSON.stringify(obj));
}
function readBody(req){
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", c => {
      size += c.length;
      if (size > MAX_BODY){ req.destroy(); return reject(new Error("Daten zu groß")); }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); }
      catch(e) { reject(new Error("ungültiges JSON")); }
    });
  });
}
const tokenOf = req => { const h = req.headers.authorization || ""; return h.startsWith("Bearer ") ? h.slice(7) : ""; };
function userOf(req){
  const s = db.sessions[tokenOf(req)];
  return s && s.exp > Date.now() ? s.user : null;
}
function newSession(name){
  const t = crypto.randomBytes(32).toString("hex");
  db.sessions[t] = {user: name, exp: Date.now() + SESSION_DAYS * 864e5};
  for (const k in db.sessions) if (db.sessions[k].exp < Date.now()) delete db.sessions[k];
  return t;
}
function revoke(name){
  for (const k in db.sessions) if (db.sessions[k].user === name) delete db.sessions[k];
}
function msg(to, from, type, text, extra = {}){
  const list = db.messages[to] ||= [];
  list.push({id: crypto.randomBytes(6).toString("hex"), from, type, text, ts: Date.now(), read: false, ...extra});
  if (list.length > 200) list.shift();
}

// Wartende Konten, die nicht freigegeben werden, verfallen nach PENDING_MINUTES (Standard 60) und werden entfernt.
const PENDING_MIN = Number(process.env.PENDING_MINUTES || 60);
function prunePending(){
  const cutoff = Date.now() - PENDING_MIN * 60000;
  let changed = false;
  for (const [n, u] of Object.entries(db.users)){
    if (u.status === "pending" && (u.created || 0) < cutoff){ delete db.users[n]; changed = true; }
  }
  if (changed) save();
}
setInterval(prunePending, 60000).unref();

// Push: Schlüssel einmalig erzeugen und in data.json halten (nicht im Repository)
function vapid(){
  if (!db.vapid){ db.vapid = webpush.generateVAPIDKeys(); save(); }
  webpush.setVapidDetails(process.env.VAPID_MAILTO || "mailto:admin@example.com", db.vapid.publicKey, db.vapid.privateKey);
  return db.vapid;
}
if (webpush) vapid();
// Sendet eine generische Benachrichtigung ohne Inhalt. Ungültige Geräte werden entfernt.
function pushTo(name, payload){
  const u = db.users[name];
  if (!webpush || !u || !u.push || !u.push.length) return;
  for (const sub of u.push){
    webpush.sendNotification(sub, JSON.stringify(payload)).catch(err => {
      if (err.statusCode === 404 || err.statusCode === 410){
        u.push = u.push.filter(x => x.endpoint !== sub.endpoint);
        save();
      }
    });
  }
}

const cleanBox = (v, max) => (v && typeof v.iv === "string" && typeof v.ct === "string" && v.iv.length <= 24 && v.ct.length <= max)
  ? {iv: v.iv, ct: v.ct} : null;

async function api(req, res, url){
  const p = url.pathname, m = req.method;
  if (m === "OPTIONS") return send(res, 204, {});

  // ---- Anmeldung und Registrierung (ohne Token) ----
  prunePending();
  if (m === "POST" && p === "/api/register"){
    const b = await readBody(req);
    const name = String(b.username || "").trim().toLowerCase();
    const pw = String(b.password || "");
    if (!USER_RE.test(name)) return send(res, 400, {error: "Name: 2–20 Zeichen (a–z, 0–9, _ -)"});
    if (pw.length < 8) return send(res, 400, {error: "Passwort: mind. 8 Zeichen"});
    // Der Admin-Name wird genauso behandelt wie ein belegter Name, damit er nicht verraten wird.
    if (db.users[name] || name === ADMIN) return send(res, 409, {error: "Name ist schon vergeben"});
    const salt = crypto.randomBytes(16).toString("hex");
    db.users[name] = {salt, hash: await hashPw(pw, salt), state: null,
      status: "pending", created: Date.now(), welcomed: false, blocked: false};
    msg(ADMIN, "System", "request", `Neue Kontoanfrage: „${name}“. Erlauben oder ablehnen?`, {name});
    pushTo(ADMIN, {title: "WebOS", body: "Neue Kontoanfrage", tag: "admin"});
    save();
    pushTo(ADMIN, {title: "WebOS", body: "Neue Kontoanfrage", url: "./"});
    return send(res, 202, {pending: true, message: "Dein Konto wartet auf Freigabe durch den Administrator."});
  }

  if (m === "POST" && p === "/api/login"){
    const b = await readBody(req);
    const name = String(b.username || "").trim().toLowerCase();
    const u = db.users[name];
    if (!u || !(await checkPw(String(b.password || ""), u))) return send(res, 401, {error: "Name oder Passwort falsch"});
    if (u.status === "pending") return send(res, 403, {error: "Dein Konto wartet noch auf Freigabe."});
    if (u.blocked) return send(res, 403, {error: "Dieses Konto ist gesperrt."});
    if (!u.welcomed){
      msg(name, "WebOS", "welcome", "Willkommen bei WebOS! Deine Einstellungen, Dateien und Apps werden in deinem Konto gespeichert.");
      u.welcomed = true;
    }
    u.lastLogin = Date.now();
    save();
    return send(res, 200, {token: newSession(name)});
  }

  if (m === "POST" && p === "/api/reset"){
    // Passwort mit Einmal-Code aus dem Admin-Bereich zurücksetzen
    const b = await readBody(req);
    const name = String(b.username || "").trim().toLowerCase();
    const r = db.resets[name];
    const pw = String(b.password || "");
    if (!r || !db.users[name] || r.exp < Date.now()) return send(res, 400, {error: "Code ungültig oder abgelaufen"});
    if (pw.length < 8) return send(res, 400, {error: "Passwort: mind. 8 Zeichen"});
    if (r.tries >= 5){ delete db.resets[name]; save(); return send(res, 400, {error: "Zu viele Versuche. Bitte neuen Code anfordern."}); }
    if (sha(String(b.code || "")) !== r.hash){ r.tries++; save(); return send(res, 400, {error: "Code falsch"}); }
    const u = db.users[name];
    const salt = crypto.randomBytes(16).toString("hex");
    u.salt = salt; u.hash = await hashPw(pw, salt);
    delete db.resets[name];
    revoke(name);
    msg(name, "WebOS", "info", "Dein Passwort wurde neu gesetzt.");
    save();
    return send(res, 200, {ok: true});
  }

  if (m === "POST" && p === "/api/logout"){
    delete db.sessions[tokenOf(req)]; save();
    return send(res, 200, {ok: true});
  }

  // ---- Ab hier mit Anmeldung ----
  const name = userOf(req);
  if (!name) return send(res, 401, {error: "nicht angemeldet"});
  const u = db.users[name];
  if (!u || u.blocked){ revoke(name); save(); return send(res, 401, {error: "nicht angemeldet"}); }

  if (m === "GET" && p === "/api/state") return send(res, 200, {state: u.state});
  if (m === "PUT" && p === "/api/state"){
    const b = await readBody(req);
    u.state = b.state ?? null; save();
    return send(res, 200, {ok: true});
  }

  if (m === "GET" && p === "/api/messages"){
    const list = (db.messages[name] || []).slice().reverse();
    return send(res, 200, {messages: list, unread: list.filter(x => !x.read).length, admin: name === ADMIN});
  }
  if (m === "POST" && p === "/api/messages/read"){
    const b = await readBody(req);
    (db.messages[name] || []).forEach(x => { if (!b.id || x.id === b.id) x.read = true; });
    save();
    return send(res, 200, {ok: true});
  }

  // ---- Push-Benachrichtigungen ----
  if (p.startsWith("/api/push/")){
    if (!webpush) return send(res, 503, {error: "Push ist auf dem Server nicht eingerichtet"});
    if (m === "GET" && p === "/api/push/key") return send(res, 200, {publicKey: vapid().publicKey});
    if (m === "POST" && p === "/api/push/subscribe"){
      const b = await readBody(req); const sub = b.subscription;
      if (!sub || typeof sub.endpoint !== "string" || sub.endpoint.length > 1000 || !sub.keys)
        return send(res, 400, {error: "Ungültige Anmeldung"});
      const entry = {endpoint: sub.endpoint, keys: {p256dh: String(sub.keys.p256dh || ""), auth: String(sub.keys.auth || "")}};
      u.push = [...(u.push || []).filter(x => x.endpoint !== entry.endpoint), entry].slice(-5);
      save(); return send(res, 200, {ok: true});
    }
    if (m === "POST" && p === "/api/push/unsubscribe"){
      const b = await readBody(req);
      u.push = (u.push || []).filter(x => x.endpoint !== b.endpoint);
      save(); return send(res, 200, {ok: true});
    }
    return send(res, 404, {error: "unbekannt"});
  }

  // ---- Chat (Ende-zu-Ende: der Server speichert nur verschlüsselte Daten) ----
  if (p.startsWith("/api/chat/")){
    if (name === ADMIN) return send(res, 403, {error: "Der Administrator ist vom Chat ausgeschlossen."});
    db.convos ||= {}; db.msgs ||= {};
    const isMember = (c, who) => !!c && c.members.includes(who);
    const usable = t => !!t && !!t.pub && t.status !== "pending" && !t.blocked;

    if (m === "POST" && p === "/api/chat/key"){
      const b = await readBody(req); const j = b.publicJwk;
      if (u.pub) return send(res, 409, {error: "Schlüssel ist schon gesetzt. Bitte den Administrator um Zurücksetzen bitten."});
      if (!j || j.kty !== "EC" || j.crv !== "P-256" || typeof j.x !== "string" || typeof j.y !== "string" || j.x.length > 100 || j.y.length > 100)
        return send(res, 400, {error: "Ungültiger Schlüssel"});
      u.pub = {kty: "EC", crv: "P-256", x: j.x, y: j.y};
      save(); return send(res, 200, {ok: true});
    }
    if (m === "GET" && p === "/api/chat/users"){
      const list = Object.entries(db.users)
        .filter(([n, x]) => n !== ADMIN && n !== name && usable(x))
        .map(([n]) => n);
      return send(res, 200, {users: list});
    }
    if (m === "GET" && p === "/api/chat/pubkey"){
      const who = String(url.searchParams.get("name") || "").toLowerCase();
      const t = db.users[who];
      if (who === ADMIN || !usable(t)) return send(res, 404, {error: "Nutzer nicht verfügbar"});
      return send(res, 200, {name: who, pub: t.pub});
    }
    if (m === "POST" && p === "/api/chat/dm"){
      const b = await readBody(req);
      const other = String(b.with || "").trim().toLowerCase();
      if (other === name || other === ADMIN || !usable(db.users[other])) return send(res, 404, {error: "Nutzer nicht verfügbar"});
      const id = "dm:" + [name, other].sort().join("|");
      db.convos[id] ||= {id, type: "dm", members: [name, other], created: Date.now()};
      save(); return send(res, 200, {id});
    }
    if (m === "POST" && p === "/api/chat/group"){
      const b = await readBody(req);
      const members = [...new Set([name, ...(Array.isArray(b.members) ? b.members : []).map(x => String(x).toLowerCase())])];
      if (members.length < 3) return send(res, 400, {error: "Eine Gruppe braucht mindestens drei Mitglieder inklusive dir."});
      if (members.length > 30) return send(res, 400, {error: "Maximal 30 Mitglieder."});
      for (const mm of members) if (mm !== name && !usable(db.users[mm]))
        return send(res, 400, {error: `„${mm}“ kann nicht hinzugefügt werden.`});
      const nameBox = cleanBox(b.nameBox, 2000);
      if (!nameBox) return send(res, 400, {error: "Gruppenname fehlt."});
      const wraps = {};
      for (const mm of members){
        if (mm === name) continue;
        const w = cleanBox((b.wraps || {})[mm] && (b.wraps || {})[mm].box, 200);
        if (!w) return send(res, 400, {error: "Schlüssel fehlt für ein Mitglied."});
        wraps[mm] = {from: name, box: w};
      }
      const id = "g:" + crypto.randomBytes(8).toString("hex");
      db.convos[id] = {id, type: "group", members, created: Date.now(), nameBox, wraps};
      save(); return send(res, 200, {id});
    }
    if (m === "GET" && p === "/api/chat/conversations"){
      const list = Object.values(db.convos).filter(c => isMember(c, name)).map(c => {
        const msgs = db.msgs[c.id] || [];
        const readAt = (u.readAt || {})[c.id] || 0;
        const base = {id: c.id, type: c.type, members: c.members,
          last: msgs.length ? msgs[msgs.length - 1].ts : c.created,
          unread: msgs.filter(x => x.ts > readAt && x.from !== name).length};
        if (c.type === "dm") base.with = c.members.find(x => x !== name);
        else { base.nameBox = c.nameBox; base.wrap = c.wraps[name] || null; }
        return base;
      }).sort((a, b) => b.last - a.last);
      return send(res, 200, {conversations: list});
    }
    if (m === "GET" && p === "/api/chat/messages"){
      const id = String(url.searchParams.get("conv") || "");
      const since = Number(url.searchParams.get("since") || 0);
      if (!isMember(db.convos[id], name)) return send(res, 404, {error: "Gespräch nicht gefunden"});
      return send(res, 200, {messages: (db.msgs[id] || []).filter(x => x.ts > since)});
    }
    if (m === "POST" && p === "/api/chat/send"){
      const b = await readBody(req);
      const c = db.convos[String(b.conv || "")];
      if (!isMember(c, name)) return send(res, 404, {error: "Gespräch nicht gefunden"});
      const box = cleanBox(b.box, 12000);
      if (!box) return send(res, 400, {error: "Ungültige Nachricht"});
      const list = db.msgs[c.id] ||= [];
      const ts = Math.max(Date.now(), list.length ? list[list.length - 1].ts + 1 : 0);
      const message = {id: crypto.randomBytes(8).toString("hex"), from: name, box, ts};
      list.push(message);
      if (list.length > 1000) list.shift();
      for (const mm of c.members) if (mm !== name) pushTo(mm, {title: "WebOS", body: "Neue Nachricht", url: "./"});
      c.members.filter(x => x !== name).forEach(x => pushTo(x, {title: "WebOS", body: "Neue Nachricht", tag: "chat"}));
      save(); return send(res, 200, {message});
    }
    if (m === "POST" && p === "/api/chat/read"){
      const b = await readBody(req);
      const c = db.convos[String(b.conv || "")];
      if (!isMember(c, name)) return send(res, 404, {error: "Gespräch nicht gefunden"});
      u.readAt ||= {}; u.readAt[c.id] = Date.now();
      save(); return send(res, 200, {ok: true});
    }
    return send(res, 404, {error: "unbekannt"});
  }

  // ---- Admin-Bereich ----
  if (p.startsWith("/api/admin/")){
    if (name !== ADMIN) return send(res, 403, {error: "nur für den Administrator"});
    if (m === "GET" && p === "/api/admin/users"){
      return send(res, 200, {users: Object.entries(db.users).map(([n, x]) => ({
        name: n, status: x.status || "active", blocked: !!x.blocked, created: x.created || null, lastLogin: x.lastLogin || null
      }))});
    }
    const b = await readBody(req);
    const target = String(b.name || "").toLowerCase();
    const t = db.users[target];
    if (!t) return send(res, 404, {error: "Konto nicht gefunden"});
    if (target === ADMIN && p !== "/api/admin/reset-code") return send(res, 400, {error: "Der Admin kann sich nicht selbst ändern"});
    if (p === "/api/admin/approve"){
      t.status = "active";
      msg(target, "WebOS", "info", "Dein Konto wurde freigegeben. Du kannst dich jetzt anmelden.");
      pushTo(target, {title: "WebOS", body: "Dein Konto wurde freigegeben.", tag: "info"});
      pushTo(target, {title: "WebOS", body: "Dein Konto wurde freigegeben", url: "./"});
    } else if (p === "/api/admin/deny"){
      delete db.users[target]; revoke(target);
    } else if (p === "/api/admin/block"){
      t.blocked = !!b.blocked;
      if (t.blocked) revoke(target);
    } else if (p === "/api/admin/reset-chat-key"){
      t.pub = null; // Nutzer legt beim nächsten Mal einen neuen Schlüssel an, alte Nachrichten bleiben unlesbar
    } else if (p === "/api/admin/reset-code"){
      const code = String(crypto.randomInt(100000, 1000000));
      db.resets[target] = {hash: sha(code), exp: Date.now() + 15 * 60000, tries: 0};
      save();
      return send(res, 200, {code, gueltig: "15 Minuten"});
    } else return send(res, 404, {error: "unbekannt"});
    save();
    return send(res, 200, {ok: true});
  }

  send(res, 404, {error: "unbekannt"});
}

const TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"};
function serveStatic(req, res, pathname){
  const file = path.join(PUBLIC, pathname === "/" ? "index.html" : pathname);
  if (!file.startsWith(PUBLIC + path.sep)){ res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err){ res.writeHead(404); return res.end("Nicht gefunden"); }
    res.writeHead(200, {"Content-Type": TYPES[path.extname(file)] || "application/octet-stream"});
    res.end(data);
  });
}

// Einmalig den Admin-Account anlegen: node server.js admin-anlegen
if (process.argv[2] === "admin-anlegen"){
  const rl = require("readline").createInterface({input: process.stdin, output: process.stdout});
  rl.question(`Passwort für den Admin (mind. 8 Zeichen): `, async pw => {
    rl.close();
    if (!ADMIN){ console.log("Fehler: ADMIN_USER ist nicht gesetzt."); process.exit(1); }
    if (pw.length < 8){ console.log("Fehler: Passwort zu kurz."); process.exit(1); }
    if (db.users[ADMIN]){ console.log("Der Admin-Account existiert bereits."); process.exit(1); }
    const salt = crypto.randomBytes(16).toString("hex");
    db.users[ADMIN] = {salt, hash: await hashPw(pw, salt), state: null, status: "active",
      created: Date.now(), welcomed: true, blocked: false};
    save();
    console.log("Admin-Account angelegt.");
    process.exit(0);
  });
} else
http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname.startsWith("/api/")) await api(req, res, url);
    else if (req.method === "GET" || req.method === "HEAD") serveStatic(req, res, url.pathname);
    else { res.writeHead(405); res.end(); }
  } catch(e) {
    send(res, 400, {error: e.message || "Fehler"});
  }
}).listen(PORT, () => console.log(`WebOS-Server läuft auf Port ${PORT}, Administrator: ${ADMIN}`));
