# WebOS auf GitHub Pages mit Codespace als Server

## 1. Frontend veröffentlichen
1. Ein Repository auf GitHub anlegen, z. B. `webos`.
2. Die Datei `public/index.html` als `index.html` ins Hauptverzeichnis legen.
3. Im Repository: Settings → Pages → Source: „Deploy from a branch“, Branch `main`, Ordner `/ (root)`.
4. Die Seite ist danach unter `https://DEIN-NAME.github.io/webos/` erreichbar.

## 2. Server im Codespace starten
```
ALLOWED_ORIGIN=https://DEIN-NAME.github.io npm start
```
`ALLOWED_ORIGIN` erlaubt der Seite auf GitHub Pages den Zugriff auf die Schnittstelle.

## 3. Port öffnen
Im Reiter „Ports“ den Port 3000 auf **Public** stellen. Die Adresse sieht etwa so aus:
`https://DEIN-CODESPACE-3000.app.github.dev`

## 4. Verbinden
Einmal aufrufen:
`https://DEIN-NAME.github.io/webos/?api=https://DEIN-CODESPACE-3000.app.github.dev`

Die Adresse wird im Browser gespeichert. Danach reicht die normale Seite ohne `?api=`.

## Wichtig
- Der Codespace muss laufen, sonst sind Anmeldung und Speicherung nicht verfügbar.
- Mit Port auf „Public“ kann jeder die Schnittstelle erreichen. Passwörter sind gehasht, aber es gibt noch kein Rate-Limit. Für einen privaten Test ist das in Ordnung, dauerhaft solltest du es verbessern.
- Die Datei `test.html` im Ordner `public` kannst du löschen.
- APK-, IPA- und EXE-Dateien werden im Browser gelesen. Sie gehen nicht an den Server, gespeichert werden nur die ausgelesenen Angaben.
