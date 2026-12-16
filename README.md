# WebOS-Server

## Starten (lokal oder in GitHub Codespaces)
1. Node.js 18 oder neuer installieren (in Codespaces ist es schon dabei).
2. `npm start`
3. Im Codespace den Port 3000 öffnen (Reiter „Ports“, Sichtbarkeit auf „Public“ oder „Private“ setzen).

## Dateien
- `server.js`: Server mit Konten, Login und Speicher-API
- `public/index.html`: die WebOS-Oberfläche
- `data.json`: wird beim ersten Start automatisch angelegt (Konten, Sitzungen, Zustand). Nicht ins Git-Repo committen.

## API
- `POST /api/register` mit `{username, password}`: legt ein Konto an, gibt `{token}` zurück
- `POST /api/login` mit `{username, password}`: gibt `{token}` zurück
- `POST /api/logout`: beendet die Sitzung
- `GET /api/state`: liefert deinen gespeicherten Zustand
- `PUT /api/state` mit `{state}`: speichert deinen Zustand

Alle Endpunkte außer Register und Login brauchen den Header `Authorization: Bearer <token>`.

## Konfiguration (Umgebungsvariablen)
- `PORT`: Port, Standard 3000
- `DATA_FILE`: Pfad zur Datenbankdatei
- `ALLOWED_ORIGIN`: nur nötig, wenn das Frontend auf einer anderen Adresse liegt, z. B. GitHub Pages

## Hinweise
- Passwörter werden mit scrypt gehasht, nie im Klartext gespeichert.
- Die Datei `data.json` ist unverschlüsselt. Für größere Nutzerzahlen wäre eine echte Datenbank sinnvoll.
- Es gibt noch kein Rate-Limit beim Login.

## Funktionen
- Konten mit Freigabe durch den Administrator (Name steht im Codespaces-Secret `ADMIN_USER`)
- Begrüßung beim ersten Login, Postfach für Hinweise
- Passwort vergessen: Der Administrator erzeugt einen Einmal-Code, der Nutzer setzt selbst ein neues Passwort
- Ende-zu-Ende verschlüsselter Chat (1:1, Gruppen folgen): Der Server speichert nur verschlüsselte Nachrichten

## Einrichtung des Administrators (einmalig)
```
node server.js admin-anlegen
```

## Tests
Verschlüsselung (ohne Server):
```
node tests/e2ee.test.js
```
Server-Ablauf (Server in einem zweiten Terminal mit `ADMIN_USER=admin1 DATA_FILE=/tmp/t.json PORT=3999 npm start` starten, Admin vorher mit `admin-anlegen` anlegen, Passwort `adminpass123`):
```
node tests/server.test.js
```

## Aufbau
- `server.js`: Server, Konten, Chat-Schnittstelle
- `public/`: Oberfläche für den Server (`npm start`)
- `docs/`: Kopie der Oberfläche für GitHub Pages
- `tests/`: Tests
- `apps/`: Beispiel-Apps als ZIP zum Installieren im App-Store
- `assets/`: Hintergrundbilder
