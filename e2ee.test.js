// Tests für den Verschlüsselungskern. Ausführen mit: node public/e2ee.test.js
globalThis.crypto ??= require("crypto").webcrypto;
const assert = require("assert");
const E = require("../public/e2ee.js");

(async () => {
  const alice = await E.createIdentity(), bob = await E.createIdentity(), eve = await E.createIdentity(), carol = await E.createIdentity();

  // 1:1: beide Seiten lesen die Nachricht, Dritte nicht
  const kAB = await E.dmKey(alice.privateJwk, bob.publicJwk);
  const kBA = await E.dmKey(bob.privateJwk, alice.publicJwk);
  const box = await E.sealText(kAB, "Hallo Bob");
  assert.equal(await E.openText(kBA, box), "Hallo Bob", "Bob liest Alices Nachricht");
  await assert.rejects(E.openText(await E.dmKey(eve.privateJwk, bob.publicJwk), box), "Eve darf nicht lesen");

  // Manipulation wird erkannt
  const bytes = E.unb64(box.ct); bytes[0] ^= 1;
  await assert.rejects(E.openText(kBA, {iv: box.iv, ct: E.b64(bytes)}), "veränderte Nachricht wird abgelehnt");

  // Gruppe: Gruppenschlüssel für Bob und Carol verschlüsselt verteilen
  const raw = E.newGroupKey();
  const wrapBob = await E.wrapGroupKey(raw, alice.privateJwk, bob.publicJwk);
  const wrapCarol = await E.wrapGroupKey(raw, alice.privateJwk, carol.publicJwk);
  const rawBob = await E.unwrapGroupKey(wrapBob, bob.privateJwk, alice.publicJwk);
  const rawCarol = await E.unwrapGroupKey(wrapCarol, carol.privateJwk, alice.publicJwk);
  assert.deepEqual(Buffer.from(rawBob), Buffer.from(raw), "Bob erhält den Gruppenschlüssel");
  assert.deepEqual(Buffer.from(rawCarol), Buffer.from(raw), "Carol erhält den Gruppenschlüssel");

  const gBob = await E.importGroupKey(rawBob), gCarol = await E.importGroupKey(rawCarol);
  const gmsg = await E.sealText(gBob, JSON.stringify({from: "bob", text: "Hi zusammen"}));
  assert.equal(JSON.parse(await E.openText(gCarol, gmsg)).text, "Hi zusammen", "Carol liest Bobs Gruppennachricht");

  // Mitglied entfernen: neuer Schlüssel, alter Schlüssel reicht nicht mehr
  const raw2 = E.newGroupKey();
  const wrapBob2 = await E.wrapGroupKey(raw2, alice.privateJwk, bob.publicJwk);
  const g2Bob = await E.importGroupKey(await E.unwrapGroupKey(wrapBob2, bob.privateJwk, alice.publicJwk));
  const newMsg = await E.sealText(g2Bob, "nur für Bob");
  await assert.rejects(E.openText(gCarol, newMsg), "Carol mit altem Schlüssel kann nicht lesen");

  // Sicherheitsnummern: stabil und verschieden für verschiedene Konten
  const fa = await E.fingerprint(alice.publicJwk);
  assert.equal(fa, await E.fingerprint(alice.publicJwk), "Sicherheitsnummer ist stabil");
  assert.notEqual(fa, await E.fingerprint(bob.publicJwk), "Sicherheitsnummern unterscheiden sich");

  console.log("Alle Tests bestanden.");
})().catch(e => { console.error("FEHLER:", e.message); process.exit(1); });
