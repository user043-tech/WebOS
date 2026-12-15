// WebOS-Server: Konten, Login und gespeicherter Zustand. Keine externen Pakete nötig.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_FILE || path.join(__dirname, "data.json");
const PUBLIC = path.join(__dirname, "public");
const ORIGIN = process.env.ALLOWED_ORIGIN || ""; // z. B. https://deinname.github.io, nur nötig bei getrenntem Frontend
const MAX_BODY = 2 * 1024 * 1024;
const SESSION_DAYS = 30;
const USER_RE = /^[a-z0-9_-]{2,20}$/;

let db = { users: {}, sessions: {} };
try { db = JSON.parse(fs.readFileSync(DATA, "utf8")); } catch (e) { /* erster Start */ }

function save() {
  const tmp = DATA + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA); // atomar schreiben, damit die Datei nicht halb geschrieben wird
}

function hashPw(pw, salt) {
  return new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, 64, (err, key) => (err ? reject(err) : resolve(key.toString("hex")))));
}

function send(res, code, obj) {
  const headers = { "Content-Type": "application/json", "Cache-Control": "no-store" };
  if (ORIGIN) {
    headers["Access-Control-Allow-Origin"] = ORIGIN;
    headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization";
    headers["Access-Control-Allow-Methods"] = "GET, PUT, POST, OPTIONS";
  }
  res.writeHead(code, headers);
  res.end(code === 204 ? "" : JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", c => {
      size += c.length;
      if (size > MAX_BODY) { req.destroy(); return reject(new Error("Daten zu groß")); }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); }
      catch (e) { reject(new Error("ungültiges JSON")); }
    });
  });
}

function tokenOf(req) {
  const h = req.headers.authorization || "";
  return h.startsWith("Bearer ") ? h.slice(7) : "";
}

function userFromToken(req) {
  const s = db.sessions[tokenOf(req)];
  if (!s || s.exp < Date.now()) return null;
  return s.user;
}

function newSession(user) {
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions[token] = { user, exp: Date.now() + SESSION_DAYS * 864e5 };
  for (const t in db.sessions) if (db.sessions[t].exp < Date.now()) delete db.sessions[t];
  save();
  return token;
}

async function handleApi(req, res, url) {
  if (req.method === "OPTIONS") return send(res, 204, {});

  if (req.method === "POST" && url === "/api/register") {
    const { username = "", password = "" } = await readBody(req);
    const name = String(username).trim().toLowerCase();
    const pw = String(password);
    if (!USER_RE.test(name)) return send(res, 400, { error: "Name: 2–20 Zeichen (a–z, 0–9, _ -)" });
    if (pw.length < 8) return send(res, 400, { error: "Passwort: mind. 8 Zeichen" });
    if (db.users[name]) return send(res, 409, { error: "Name ist schon vergeben" });
    const salt = crypto.randomBytes(16).toString("hex");
    db.users[name] = { salt, hash: await hashPw(pw, salt), state: null };
    return send(res, 201, { token: newSession(name) });
  }

  if (req.method === "POST" && url === "/api/login") {
    const { username = "", password = "" } = await readBody(req);
    const name = String(username).trim().toLowerCase();
    const u = db.users[name];
    const hash = u ? await hashPw(String(password), u.salt) : "";
    const ok = u && crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(u.hash));
    if (!ok) return send(res, 401, { error: "Name oder Passwort falsch" });
    return send(res, 200, { token: newSession(name) });
  }

  if (req.method === "POST" && url === "/api/logout") {
    delete db.sessions[tokenOf(req)];
    save();
    return send(res, 200, { ok: true });
  }

  const user = userFromToken(req);
  if (!user) return send(res, 401, { error: "nicht angemeldet" });

  if (req.method === "GET" && url === "/api/state") {
    return send(res, 200, { state: db.users[user].state });
  }
  if (req.method === "PUT" && url === "/api/state") {
    const body = await readBody(req);
    db.users[user].state = body.state ?? null;
    save();
    return send(res, 200, { ok: true });
  }

  send(res, 404, { error: "unbekannt" });
}

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" };

function serveStatic(req, res, url) {
  const file = path.join(PUBLIC, url === "/" ? "index.html" : url);
  if (!file.startsWith(PUBLIC + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end("Nicht gefunden"); }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
    res.end(data);
  });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost").pathname;
  try {
    if (url.startsWith("/api/")) await handleApi(req, res, url);
    else if (req.method === "GET") serveStatic(req, res, url);
    else { res.writeHead(405); res.end(); }
  } catch (e) {
    send(res, 400, { error: e.message || "Fehler" });
  }
}).listen(PORT, () => console.log(`WebOS-Server läuft auf Port ${PORT}`));
