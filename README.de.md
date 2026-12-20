<p align="center">
  <img src="data/icons/hicolor/scalable/apps/io.github.Styx85.Tresorwart.svg" width="128" height="128" alt="Tresorwart-Symbol">
</p>

<h1 align="center">Tresorwart</h1>

*[English](README.md)*

GNOME-App, die Passwort-Tresore gesund hält. Sie liest **Bitwarden** (Cloud USA/EU),
**Vaultwarden** (eigener Server) und **KeePass-Dateien** (KeePassXC, `.kdbx`), läuft lokal und braucht
keinen eigenen Server. Mehrere Konten nebeneinander sind möglich. Die Oberfläche gibt es auf Deutsch
und Englisch.

> **Status: frühe Version.** Die Prüfungen sind gut erprobt. Das Schreiben in Tresore (Übernehmen,
> Ersetzen, Bereinigen) ist ebenfalls getestet, aber noch nicht lange im Alltag gelaufen. Vorher eine
> Sicherung des Tresors anlegen.

![Übersicht](docs/bilder/2-uebersicht-de.png)

## Was sie kann

- **Gesundheit:** Passwörter in Datenlecks (Have I Been Pwned), schwache (zxcvbn), mehrfach genutzte,
  lange nicht geänderte Passwörter, doppelte Einträge (gleiche Seite und gleicher Benutzer) und
  unverschlüsselte `http://`-Adressen. Jeder Eintrag bekommt eine Ampel; nach Seite sortiert stehen
  Seiten mit mehreren Einträgen unter einer eigenen Überschrift.
- **Verbesserungen:** wo 2FA oder ein Passkey möglich, aber nicht im Tresor ist. Wichtige Konten
  (Bank, Mail, Google, Behörden) kommen zuerst.
- **Passwort ändern:** öffnet `https://<seite>/.well-known/change-password` und legt ein neues
  Zufallspasswort für 30 Sekunden in die Zwischenablage.

![Eintrag im Detail](docs/bilder/3-eintrag-de.png)

- **Andere Speicher abgleichen:** liest Firefox/LibreWolf, Chromium/Chrome/Brave/Vivaldi/Edge und den
  GNOME-Schlüsselbund. Zeigt, was im Tresor fehlt, wo ein Browser ein neueres oder veraltetes Passwort
  hat, was gleich ist und welche Dubletten der Tresor hat. Beim Lesen bleiben von jedem Passwort nur
  Prüfwert und Stärke. Browserdateien werden aus einer Kopie im Arbeitsspeicher gelesen.

![Andere Speicher](docs/bilder/4-andere-speicher-de.png)

- **Haupttresor und Überführen:** Unter „Andere Speicher“ legt man ein Konto als Haupttresor fest.
  Das kann ein Bitwarden/Vaultwarden-Konto sein, eine KeePass-Datei, ein Firefox- oder
  Chrome/Chromium-Profil oder der GNOME-Schlüsselbund. Danach kann man:
  - fehlende Zugänge einzeln, eine Auswahl oder alle auf einmal übernehmen
  - neuere Passwörter das alte ersetzen lassen, einzeln, eine Auswahl oder alle auf einmal (das alte
    bleibt im Verlauf)
  - Dubletten zusammenführen, mit Vergleichstabelle und Auswahl, wo sich Felder unterscheiden
  - Ordner aufräumen (Bitwarden, KeePass): Vorschläge für Einträge ohne Ordner nach anpassbaren Regeln,
    leere Ordner löschen

  Vor jedem Schreiben zeigt eine Vorschau, was passiert; erst dann wird das Passwort frisch aus der
  Quelle gelesen. In Browser wird nur bei geschlossenem Browser geschrieben, und nur Adresse, Benutzer
  und Passwort. „Rückgängig“ geht bis zum Sperren, aber nie über Änderungen hinweg, die inzwischen
  jemand anderes gemacht hat. Gelöschtes landet im Papierkorb.
- **Aufräumen:** Je Speicher drei Schritte: Fehlendes übernehmen, neuere Passwörter übernehmen, dann dort
  löschen, was genau so im Haupttresor steht (auf Wunsch auch Veraltetes). Bei KeePass kann es stattdessen in
  eine frei benannte Gruppe wandern. Was stehen bleibt, zeigt die App mit Grund. Ein vierter
  Schritt löst einen Browser als Passwortspeicher ganz auf: Für jeden Rest wählst du „Behalten“ (Eintrag im
  Haupttresor) oder „Löschen“, danach sind die gespeicherten Passwörter dort weg. Aus Browsern wird nur
  gelöscht, wenn sie geschlossen sind, immer mit Sicherung vorher und mit „Rückgängig“.

![Ergebnis des Abgleichs](docs/bilder/5-ergebnis-de.png)

![Dubletten zusammenführen](docs/bilder/6-zusammenfuehren-de.png)

![Ordner einsortieren](docs/bilder/7-ordner-de.png)

## Installation

Die Befehle sind für Arch Linux. Auf anderen Distributionen dieselben Pakete unter ihrem dortigen
Namen installieren (GTK 4, libadwaita, PyGObject, requests, zxcvbn, Bitwarden-CLI).

```sh
sudo pacman -S bitwarden-cli python-zxcvbn      # einmalig; GTK 4, libadwaita, PyGObject, requests bringt GNOME mit
sudo pacman -S python-pykeepass                 # nur für KeePass-Dateien
sudo pacman -S pcsclite ccid && sudo systemctl enable --now pcscd.socket   # nur für einen USB-Schlüssel
./install.sh                                    # ohne sudo: ~/.local/bin/tresorwart + Eintrag im App-Menü
```

Danach im App-Menü „Tresorwart“ starten (Rechtsklick → „Demo“ für erfundene Einträge) oder:

```sh
tresorwart                 # zuletzt benutztes Konto; weitere über den Konten-Knopf oben links
tresorwart --demo          # erfundene Einträge, ganz ohne Tresor
tresorwart --profil NAME   # nur für Entwicklung/Test: genau dieses Konto, eigene Instanz
```

![Gesperrt](docs/bilder/1-gesperrt-de.png)

Beim ersten Start „Konto einrichten“: Anbieter wählen (Bitwarden USA, Bitwarden EU oder eigener
Server, z. B. Vaultwarden – optional mit eigener Zertifizierungsstelle unter „Erweitert“), dann
einmalig anmelden. Danach nur noch das Hauptpasswort.

Anmeldewege (Grenzen der Bitwarden-CLI):

| Zweiter Faktor | Anmeldung in Tresorwart |
|---|---|
| keiner | Nur Hauptpasswort |
| Authenticator-App (TOTP) | + Authenticator-App |
| E-Mail | + Code per E-Mail (erst leer lassen → Code kommt, dann eintragen) |
| YubiKey OTP | + YubiKey (OTP) |
| nur Passkey/FIDO2, Duo – oder Bitwarden will „neues Gerät“ per E-Mail bestätigen | API-Schlüssel (Web-Tresor → Einstellungen → Sicherheit → Schlüssel), entsperrt wird weiter mit dem Hauptpasswort |

**KeePass-Dateien:** Datei und optional Schlüsseldatei wählen, entsperren mit dem Hauptpasswort (oder
nur der Schlüsseldatei). Tresorwart verwirft das Hauptpasswort nach dem Öffnen und liest die Datei neu,
wenn KeePassXC oder ein Sync sie ändert. Papierkorb und Vorlagen zählen nicht mit; Feldverweise, TOTP
(KeePassXC und KeePass 2) und KeePassXC-Passkeys werden erkannt. Dateien mit YubiKey-Challenge-Response
gehen noch nicht.

**USB-Schlüssel (experimentell):** Ein Nitrokey 3 oder YubiKey 5 kann die App durch bloßes Einstecken
öffnen, ohne Berühren und ohne PIN; Abziehen sperrt. Eingeschaltet wird das beim Entsperren. Das
Hauptpasswort liegt dann verschlüsselt auf diesem Rechner, und wer Rechner und Schlüssel hat, kann den
Tresor öffnen. Das Hauptpasswort funktioniert immer weiter. Beim YubiKey einmal Platz 2
einrichten: `ykman otp chalresp --generate 2`. Mit echten Schlüsseln noch nicht getestet.

## Download prüfen

Jedes Release auf GitHub enthält ein Wheel, das Quellarchiv und `SHA256SUMS`. GitHub Actions baut
beides zweimal aus dem markierten Commit und veröffentlicht nur, wenn beide Bauläufe Byte für Byte
gleich sind; dazu kommt eine signierte Herkunftsbescheinigung (wer hat was aus welchem Commit gebaut).
So prüfst du einen Download:

```sh
gh release download v0.4.3 -R Styx85/tresorwart
sha256sum -c SHA256SUMS
gh attestation verify tresorwart-0.4.3-py3-none-any.whl -R Styx85/tresorwart \
    --signer-workflow Styx85/tresorwart/.github/workflows/release.yml
gh attestation verify tresorwart-0.4.3.tar.gz -R Styx85/tresorwart \
    --signer-workflow Styx85/tresorwart/.github/workflows/release.yml
```

Selbst nachbauen geht auch: Quellarchiv entpacken (oder das Tag auschecken), die gepinnten Werkzeuge
mit `pip install --require-hashes --no-deps -r build-requirements.txt` installieren und
`./paket-bauen.sh` starten – es baut zweimal und gibt dieselben `SHA256SUMS` aus. Releases entstehen
auf Ubuntu 24.04 mit Python 3.13; ein anderes Python oder zlib (z. B. zlib-ng) kann das Wheel anders
komprimieren.

Das Wheel lässt sich mit `pipx install --system-site-packages tresorwart-0.4.3-py3-none-any.whl`
installieren (GTK, libadwaita und PyGObject kommen vom System); am bequemsten bleibt `./install.sh`
aus dem Repo, weil es auch den Eintrag im App-Menü anlegt.

## Sicherheit

- **Tresor-Zugriff nur über die offizielle Bitwarden-CLI.** `bw serve` läuft als Kindprozess und ist
  über ein privates Socket-Paar angebunden (`--hostname fd+connected://N`): kein offener Port, keine
  Socket-Datei. Das Hauptpasswort geht nur über diese Verbindung an `bw` (bei der einmaligen Anmeldung
  über eine Umgebungsvariable des Kindprozesses) – nie über die Kommandozeile, nie auf die Platte.
- **Keine Klartext-Passwörter gehalten:** Beim Einlesen wird pro Passwort nur SHA-1 (für HIBP und
  „mehrfach genutzt“) und die Stärke berechnet, danach wird die Liste geleert. Keine Logs mit Inhalten.
- **Vor dem Schreiben** prüft die App, ob im Ziel noch das gelesene Passwort steht (sonst bricht sie ab
  und bittet ums Neu-Einlesen), fasst Einträge einer Bitwarden-Organisation nie an und schreibt Dateien
  atomar. Sicherungen werden nach 30 Tagen gelöscht.
- **Automatisch sperren** bei Bildschirmsperre, Ruhezustand, 5 min System-Leerlauf oder 15 min ohne
  Bedienung der App (Profil-Datei: `leerlauf_minuten`, `app_leerlauf_minuten`). Beim Sperren wird auch
  die Zwischenablage geleert, falls sie noch das erzeugte Passwort hält.
- **Netz nur zu:** dem Server des Kontos (über `bw`), `api.pwnedpasswords.com` (nur 5 Zeichen des
  SHA-1, mit `Add-Padding`), `api.2fa.directory` und `passkeys-api.2fa.directory` (öffentliche Listen,
  eine Woche zwischengespeichert in `~/.cache/tresorwart`).
- **Dateien:** `~/.config/tresorwart/profile/<konto>.json` (Server, E-Mail, Anmeldeweg, Pfad der CA,
  ausgeblendete 2FA-Hinweise als Eintrags-IDs – nichts Geheimes), `~/.local/share/tresorwart/<konto>/bw`
  (verschlüsselter Zwischenstand von `bw`, Rechte 700). „Konto aus Tresorwart entfernen“ meldet ab und
  löscht beides; der Tresor auf dem Server bleibt unberührt.

Grenzen: Python kann Speicher nicht gezielt überschreiben – Passwörter liegen beim Einlesen kurz im
Speicher des Prozesses. „2FA im Tresor“ heißt: TOTP oder Passkey ist im Eintrag hinterlegt; ob 2FA
anderswo (SMS, App des Anbieters) aktiv ist, kann Tresorwart nicht sehen – dafür gibt es den Schalter
„2FA ist außerhalb des Tresors aktiv“. Bei der einmaligen Anmeldung stehen E-Mail und ggf. der
6-stellige 2FA-Code kurz in der Kommandozeile von `bw login` (für andere lokale Benutzer per `ps`
sichtbar; der Code ist danach wertlos).

## Sprachen

Die Oberfläche nutzt gettext (Textbereich `tresorwart`). Die Texte im Code sind Deutsch, Englisch liegt
als `po/en.po` bei. Die Sprache folgt der Systemeinstellung (`LANGUAGE`, `LANG`); für eine Sprache ohne
Übersetzung zeigt Tresorwart Englisch.

- Ausprobieren: `LANGUAGE=en tresorwart`
- Neue Texte einsammeln und Übersetzungen bauen: `po/aktualisieren.sh`
- Neue Sprache: `msginit -i po/tresorwart.pot -l fr -o po/fr.po`, übersetzen, Sprache in `po/LINGUAS`
  eintragen, `po/aktualisieren.sh`.
- Im Code: `tr("…")`, Mehrzahl `ntr("{n} Eintrag", "{n} Einträge", n).format(n=n)`, Platzhalter immer
  mit Namen. Die Funktionen heißen `tr`/`ntr` statt `_`, weil `_` im Code oft ein Wegwerf-Parameter ist.

## Entwicklung

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q    # Tests (ohne Netz, ohne Tresor)
python3 -m tresorwart --demo
```

Schreibende Tests gegen einen echten Server nur mit einem Wegwerf-Vaultwarden (z. B. im Container auf
localhost) und erfundenen Einträgen – nie gegen den eigenen Tresor.
Für die Entwicklung zeigt `TRESORWART_BW_DATEN` auf ein anderes bw-Datenverzeichnis (nur zusammen mit
`--profil`; solche Konten liegen getrennt unter `…/tresorwart/entwicklung` und tauchen nie in der
Kontenliste auf).

## Quellen

2FA-Daten aus dem [2FA Directory](https://2fa.directory/) von [2factorauth](https://github.com/2factorauth/)
(MIT-Lizenz); Passkey-Daten aus [passkeys.2fa.directory](https://passkeys.2fa.directory/).
Lecks: [Have I Been Pwned – Pwned Passwords](https://haveibeenpwned.com/Passwords).

## Lizenz

GPL-3.0-or-later, siehe [LICENSE](LICENSE).
