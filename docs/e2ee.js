// WebOS E2EE: Ende-zu-Ende-Verschlüsselung für Chats (1:1 und Gruppen).
// Der Server speichert nur öffentliche Schlüssel und verschlüsselte Daten.
// Die privaten Schlüssel bleiben im Browser des Nutzers.
const E2EE = (() => {
  const subtle = globalThis.crypto.subtle;
  const rnd = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = u8 => { let s = ""; u8.forEach(b => s += String.fromCharCode(b)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const ECDH = {name: "ECDH", namedCurve: "P-256"};

  // Eigene Schlüssel: ein Schlüsselpaar pro Konto und Gerät
  async function createIdentity(){
    const kp = await subtle.generateKey(ECDH, true, ["deriveKey"]);
    return {
      publicJwk: await subtle.exportKey("jwk", kp.publicKey),
      privateJwk: await subtle.exportKey("jwk", kp.privateKey)
    };
  }

  // Gemeinsamer Schlüssel zweier Konten. Beide Seiten erhalten denselben Schlüssel.
  async function dmKey(myPrivJwk, theirPubJwk){
    const priv = await subtle.importKey("jwk", myPrivJwk, ECDH, false, ["deriveKey"]);
    const pub = await subtle.importKey("jwk", theirPubJwk, ECDH, false, []);
    return subtle.deriveKey({name: "ECDH", public: pub}, priv, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  }

  // Verschlüsselung mit AES-GCM: Jede Nachricht hat eine eigene Zufallszahl (IV).
  // Manipulierte Daten werden beim Entschlüsseln erkannt und abgelehnt.
  async function seal(key, bytes){
    const iv = rnd(12);
    const ct = await subtle.encrypt({name: "AES-GCM", iv}, key, bytes);
    return {iv: b64(iv), ct: b64(new Uint8Array(ct))};
  }
  async function open(key, box){
    const pt = await subtle.decrypt({name: "AES-GCM", iv: unb64(box.iv)}, key, unb64(box.ct));
    return new Uint8Array(pt);
  }
  const sealText = (key, text) => seal(key, enc.encode(text));
  const openText = async (key, box) => dec.decode(await open(key, box));

  // Gruppen: ein zufälliger Gruppenschlüssel, für jedes Mitglied einzeln verschlüsselt
  const newGroupKey = () => rnd(32);
  const importGroupKey = raw => subtle.importKey("raw", raw, {name: "AES-GCM"}, false, ["encrypt", "decrypt"]);
  async function wrapGroupKey(raw, myPrivJwk, theirPubJwk){
    return seal(await dmKey(myPrivJwk, theirPubJwk), raw);
  }
  async function unwrapGroupKey(box, myPrivJwk, theirPubJwk){
    return open(await dmKey(myPrivJwk, theirPubJwk), box);
  }

  // Sicherheitsnummer: Zwei Nutzer vergleichen sie, um einen Schlüsseltausch durch den Server zu erkennen
  async function fingerprint(pubJwk){
    const canon = JSON.stringify({crv: pubJwk.crv, x: pubJwk.x, y: pubJwk.y});
    const h = new Uint8Array(await subtle.digest("SHA-256", enc.encode(canon)));
    const hex = [...h].map(x => x.toString(16).padStart(2, "0")).join("");
    return hex.slice(0, 32).match(/.{4}/g).join(" ");
  }

  return {createIdentity, dmKey, seal, open, sealText, openText, newGroupKey, importGroupKey,
    wrapGroupKey, unwrapGroupKey, fingerprint, b64, unb64};
})();
if (typeof module !== "undefined") module.exports = E2EE;
