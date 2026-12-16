globalThis.crypto ??= require("crypto").webcrypto;
const E = require("../public/e2ee.js");
const assert = require("assert");
const fs = require("fs");
const B = process.env.BASE || "http://127.0.0.1:3999";
async function call(method, path, token, body){
  const r = await fetch(B + path, {method, headers: {"Content-Type": "application/json", ...(token ? {Authorization: "Bearer " + token} : {})}, body: body ? JSON.stringify(body) : undefined});
  const d = await r.json().catch(() => ({}));
  return {status: r.status, ...d};
}
(async () => {
  const adm = await call("POST", "/api/login", null, {username: "admin1", password: "adminpass123"});
  assert.equal(adm.status, 200, "Admin-Anmeldung");
  for (const n of ["alice", "bob", "carol"]) assert.equal((await call("POST", "/api/register", null, {username: n, password: "passwort123"})).status, 202);
  assert.equal((await call("POST", "/api/login", null, {username: "alice", password: "passwort123"})).status, 403, "wartend kann nicht anmelden");
  assert.equal((await call("POST", "/api/register", null, {username: "admin1", password: "passwort123"})).status, 409, "Admin-Name bleibt verborgen");
  for (const n of ["alice", "bob", "carol"]) assert.equal((await call("POST", "/api/admin/approve", adm.token, {name: n})).status, 200);
  const tok = {};
  for (const n of ["alice", "bob", "carol"]) tok[n] = (await call("POST", "/api/login", null, {username: n, password: "passwort123"})).token;
  const id = {};
  for (const n of ["alice", "bob", "carol"]) id[n] = await E.createIdentity();
  for (const n of ["alice", "bob", "carol"]) assert.equal((await call("POST", "/api/chat/key", tok[n], {publicJwk: id[n].publicJwk})).status, 200);
  assert.equal((await call("POST", "/api/chat/key", tok.alice, {publicJwk: id.bob.publicJwk})).status, 409, "Schlüssel nicht überschreibbar");
  assert.equal((await call("GET", "/api/chat/conversations", adm.token)).status, 403, "Admin ohne Chat-Zugriff");
  const users = (await call("GET", "/api/chat/users", tok.alice)).users;
  assert.ok(users.includes("bob") && !users.includes("admin1"), "Admin fehlt in der Nutzerliste");

  // 1:1
  const dm = await call("POST", "/api/chat/dm", tok.alice, {with: "bob"});
  const box = await E.sealText(await E.dmKey(id.alice.privateJwk, id.bob.publicJwk), "Hi Bob, geheim");
  assert.equal((await call("POST", "/api/chat/send", tok.alice, {conv: dm.id, box})).status, 200);
  const got = await call("GET", `/api/chat/messages?conv=${dm.id}&since=0`, tok.bob);
  assert.equal(await E.openText(await E.dmKey(id.bob.privateJwk, id.alice.publicJwk), got.messages[0].box), "Hi Bob, geheim");
  assert.ok(!fs.readFileSync((process.env.DATA_FILE || "/tmp/t.json"), "utf8").includes("Hi Bob, geheim"), "kein Klartext auf dem Server");
  assert.equal((await call("GET", "/api/chat/conversations", tok.bob)).conversations[0].unread, 1);
  await call("POST", "/api/chat/read", tok.bob, {conv: dm.id});
  assert.equal((await call("GET", "/api/chat/conversations", tok.bob)).conversations[0].unread, 0);

  // Gruppe
  const raw = E.newGroupKey();
  const wraps = {};
  for (const n of ["bob", "carol"]) wraps[n] = {box: await E.wrapGroupKey(raw, id.alice.privateJwk, id[n].publicJwk)};
  const nameBox = await E.sealText(await E.importGroupKey(raw), "Team");
  const g = await call("POST", "/api/chat/group", tok.alice, {members: ["bob", "carol"], wraps, nameBox});
  assert.equal(g.status, 200, JSON.stringify(g));
  const bobG = (await call("GET", "/api/chat/conversations", tok.bob)).conversations.find(c => c.id === g.id);
  const gkBob = await E.importGroupKey(await E.unwrapGroupKey(bobG.wrap.box, id.bob.privateJwk, id.alice.publicJwk));
  assert.equal(await E.openText(gkBob, bobG.nameBox), "Team");
  assert.equal((await call("POST", "/api/chat/send", tok.bob, {conv: g.id, box: await E.sealText(gkBob, "Hallo Team")})).status, 200);
  const carolG = (await call("GET", "/api/chat/conversations", tok.carol)).conversations.find(c => c.id === g.id);
  const gkCarol = await E.importGroupKey(await E.unwrapGroupKey(carolG.wrap.box, id.carol.privateJwk, id.alice.publicJwk));
  const cm = (await call("GET", `/api/chat/messages?conv=${g.id}&since=0`, tok.carol)).messages;
  assert.equal(await E.openText(gkCarol, cm[0].box), "Hallo Team", "Carol liest die Gruppennachricht");

  // Fremde haben keinen Zugriff
  await call("POST", "/api/register", null, {username: "dave", password: "passwort123"});
  await call("POST", "/api/admin/approve", adm.token, {name: "dave"});
  const tokD = (await call("POST", "/api/login", null, {username: "dave", password: "passwort123"})).token;
  assert.equal((await call("GET", `/api/chat/messages?conv=${g.id}&since=0`, tokD)).status, 404, "Dave sieht den Gruppenchat nicht");

  // Admin setzt den Schlüssel zurück, Nutzer bekommt einen neuen
  assert.equal((await call("POST", "/api/admin/reset-chat-key", adm.token, {name: "carol"})).status, 200);
  const id2 = await E.createIdentity();
  assert.equal((await call("POST", "/api/chat/key", tok.carol, {publicJwk: id2.publicJwk})).status, 200);

  console.log("Server-Tests bestanden.");
})().catch(e => { console.error("FEHLER:", e.message); process.exit(1); });
