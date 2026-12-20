"""Zugriff auf den Tresor über die offizielle Bitwarden-CLI `bw`.

Schnell und privat: `bw serve` läuft als ein dauerhafter Kindprozess, verbunden
über ein privates Socket-Paar (`--hostname fd+connected://N`). Es gibt also
keinen offenen TCP-Port und keine Socket-Datei – nur dieser Prozess kann mit
dem Tresor reden. `bw` startet nur einmal (Node braucht ~1,5 s), danach
dauern Abfragen Millisekunden.

- Das Hauptpasswort geht nur über diese private Verbindung an `bw`
  (nicht über Kommandozeile, Umgebung oder Platte).
- Die Anmeldung (einmalig je Profil) gibt es in `bw serve` nicht; dafür kurz
  `bw login` mit dem Passwort in einer Umgebungsvariablen des Kindprozesses
  (unter Linux nur für den eigenen Benutzer lesbar).
- Jedes Profil hat ein eigenes bw-Datenverzeichnis. Darin liegt nur der
  verschlüsselte Zwischenstand von `bw` selbst.
"""

from __future__ import annotations

import ctypes
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from tresorwart.i18n import tr


# Direkt nach einem Sync kennt bw serve seine Einträge kurz nicht (gemessen rund 0,1 s): „Not found“
# oder eine leere Liste. Dann mehrmals nachfragen, bevor wir es glauben.
# EN: right after a sync bw serve briefly (about 0.1 s) does not know its entries; ask again before believing it.
NACHFRAGEN = 10
NACHFRAGE_PAUSE_S = 0.15


class BwFehler(Exception):
    pass


class BwCodeNoetig(BwFehler):
    """Anmeldung braucht (noch) einen Code – bei E-Mail-2FA ist er jetzt unterwegs."""


class BwFehlt(BwFehler):
    pass


class FalschesPasswort(BwFehler):
    """Hauptpasswort (oder Schlüsseldatei) falsch – erkannt am Typ, nicht am (übersetzten) Text."""


class VonHandNoetig(BwFehler):
    """Passkey oder Anhang: nicht automatisch zusammenführen – beim Sammel-Zusammenführen überspringen.
    EN: passkey or attachment: do not merge automatically – skipped when merging in bulk."""


class SchonVorhanden(BwFehler):
    """Den Zugang gibt es im Ziel schon (Browser): bei Mehrfach-Übernahme überspringen."""


_FALSCHES_PASSWORT = ("invalid master password", "invalid_grant", "username or password is incorrect",
                      "provided key is not the expected type")   # letzteres: neuere bw-Versionen beim Entsperren


def falsches_passwort(text: str) -> bool:
    low = (text or "").lower()
    return any(t in low for t in _FALSCHES_PASSWORT)


def _kurz(text: str) -> str:
    for zeile in (text or "").splitlines():
        zeile = zeile.strip()
        if zeile and not zeile.startswith("at ") and "node_modules" not in zeile:
            return zeile[:200]
    return tr("Unbekannter Fehler von bw")


class _SockVerbindung(http.client.HTTPConnection):
    """HTTP über das private Socket-Paar; schließt den Socket nie selbst (gehört BwClient)."""

    def __init__(self, sock: socket.socket):
        super().__init__("bw")
        self._eigene = sock

    def connect(self):
        self.sock = self._eigene

    def close(self):
        self.sock = None  # den gemeinsamen Socket nicht schließen
        super().close()


try:
    # schon im Elternprozess laden: dlopen im Kind nach fork() eines Prozesses mit Fäden kann hängen
    _PRCTL = ctypes.CDLL("libc.so.6", use_errno=True).prctl
except OSError:
    _PRCTL = None


def _elternwaechter():
    """Im Kindprozess: bw beenden, wenn Tresorwart stirbt (Schlüssel nicht verwaist im Speicher)."""
    if _PRCTL is not None:
        _PRCTL(1, signal.SIGTERM)  # PR_SET_PDEATHSIG


class BwClient:
    def __init__(self, datenverzeichnis: Path, bw_pfad: str | None = None, ca_datei: str | None = None):
        self.datenverzeichnis = Path(datenverzeichnis)
        self.ca_datei = ca_datei or None
        self.bw = bw_pfad or os.environ.get("TRESORWART_BW") or shutil.which("bw")
        self._prozess: subprocess.Popen | None = None
        self._sock: socket.socket | None = None
        self._verbindung: _SockVerbindung | None = None
        self._sperre = threading.RLock()
        self.entsperrt = False
        self._sperr_nr = 0          # jedes Sperren zählt hoch: ein langsames Entsperren danach verfällt

    # --- Umgebung -----------------------------------------------------------
    def _umgebung(self, geheim: dict[str, str] | None = None) -> dict[str, str]:
        # geerbte NODE_*-Einstellungen (z. B. NODE_TLS_REJECT_UNAUTHORIZED=0, fremde CA-Dateien) nie an bw
        env = {k: v for k, v in os.environ.items() if not k.startswith(("BW_", "NODE_"))}
        env["BITWARDENCLI_APPDATA_DIR"] = str(self.datenverzeichnis)
        env["BW_NOINTERACTION"] = "true"
        if self.ca_datei:
            env["NODE_EXTRA_CA_CERTS"] = self.ca_datei
        if geheim:
            env.update(geheim)
        return env

    def _verzeichnis(self) -> None:
        self.datenverzeichnis.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.datenverzeichnis, 0o700)

    # --- einzelne CLI-Aufrufe (nur Anmeldung/Server) ------------------------
    def _cli(self, args: list[str], geheim: dict[str, str] | None = None, zeit: int = 120) -> str:
        if not self.bw:
            raise BwFehlt(tr("Bitwarden-CLI »bw« nicht gefunden"))
        self._verzeichnis()
        try:
            erg = subprocess.run([self.bw, *args, "--nointeraction"], env=self._umgebung(geheim),
                                 stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=zeit)
        except FileNotFoundError as e:
            raise BwFehlt(tr("Bitwarden-CLI »bw« nicht gefunden")) from e
        except subprocess.TimeoutExpired as e:
            raise BwFehler(tr("bw antwortet nicht (Zeitüberschreitung)")) from e
        if erg.returncode != 0:
            raise BwFehler(_kurz(erg.stderr or erg.stdout))
        return erg.stdout

    def server_setzen(self, url: str) -> None:
        if not url.startswith("https://"):
            raise BwFehler(tr("Server-Adresse muss mit https:// beginnen"))
        self.beenden()
        self._cli(["config", "server", url])

    def anmelden(self, email: str, passwort: str, methode: int | None = None, code: str | None = None) -> None:
        """Einmalige Anmeldung je Konto; danach entsperren über bw serve.

        methode: bw-2FA-Verfahren (0 App, 1 E-Mail, 3 YubiKey-OTP). Bei E-Mail ohne Code
        verschickt bw den Code und meldet BwCodeNoetig.
        """
        self.beenden()  # bw serve muss den neuen Anmeldestand frisch lesen
        args = ["login", email, "--passwordenv", "TW_HP", "--raw"]
        if methode is not None:
            args += ["--method", str(int(methode))]
        if code:
            args += ["--code", code]
        self._login(args, {"TW_HP": passwort})
        self._nach_login_entsperren(passwort)

    def anmelden_apikey(self, client_id: str, client_secret: str, passwort: str) -> None:
        """Anmeldung per persönlichem API-Schlüssel (umgeht 2FA-Abfrage, z. B. FIDO2-only)."""
        self.beenden()
        self._login(["login", "--apikey", "--raw"], {"BW_CLIENTID": client_id, "BW_CLIENTSECRET": client_secret})
        self._nach_login_entsperren(passwort)

    def _nach_login_entsperren(self, passwort: str) -> None:
        """Angemeldet, aber Entsperren scheitert (z. B. API-Schlüssel ok, Hauptpasswort falsch):
        wieder abmelden, damit kein halb eingerichtetes Konto zurückbleibt."""
        try:
            self.starten()
            self.entsperren(passwort)
        except BaseException:
            try:
                self.abmelden()
            except BwFehler:
                pass
            raise

    def _login(self, args: list[str], geheim: dict[str, str]) -> None:
        try:
            self._cli(args, geheim=geheim)
        except BwFehler as e:
            t = str(e).lower()
            if "code is required" in t:
                raise BwCodeNoetig(str(e)) from e
            if "no provider selected" in t:
                raise BwCodeNoetig(tr("Dieses Konto hat mehrere 2FA-Verfahren – bitte eines auswählen.")) from e
            raise

    # --- bw serve -----------------------------------------------------------
    def starten(self, warten_s: float = 30.0) -> None:
        """Startet bw serve (falls nicht schon laufend) und wartet, bis es antwortet."""
        with self._sperre:
            if self._prozess and self._prozess.poll() is None:
                return
            if not self.bw:
                raise BwFehlt(tr("Bitwarden-CLI »bw« nicht gefunden"))
            self._verzeichnis()
            ich, kind = socket.socketpair()
            try:
                self._prozess = subprocess.Popen(
                    [self.bw, "serve", "--hostname", f"fd+connected://{kind.fileno()}"],
                    pass_fds=[kind.fileno()], env=self._umgebung(), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                    preexec_fn=_elternwaechter)
            except FileNotFoundError as e:
                ich.close()
                raise BwFehlt(tr("Bitwarden-CLI »bw« nicht gefunden")) from e
            finally:
                kind.close()
            self._sock = ich
            self._verbindung = None
            self.entsperrt = False
            # Die erste Anfrage wartet einfach, bis Node hochgefahren ist (~1,5 s).
            try:
                self._anfrage("GET", "/status", zeit=warten_s)
            except BwFehler as e:
                self.beenden()
                raise BwFehler(tr("bw serve startet nicht")) from e

    def _anfrage(self, methode: str, pfad: str, koerper: dict | None = None, zeit: float = 120) -> dict:
        eintrag = pfad.startswith(("/object/item/", "/restore/item/"))
        for versuch in range(NACHFRAGEN + 1):
            try:
                return self._anfrage_einmal(methode, pfad, koerper, zeit)
            except BwFehler as e:             # „Not found“: bw hat nichts getan, Wiederholen ist gefahrlos
                if not eintrag or versuch == NACHFRAGEN or str(e).strip(" .").lower() != "not found":
                    raise
            time.sleep(NACHFRAGE_PAUSE_S)

    def _anfrage_einmal(self, methode: str, pfad: str, koerper: dict | None, zeit: float) -> dict:
        with self._sperre:
            if not self._sock:
                raise BwFehler(tr("bw läuft nicht"))
            if self._verbindung is None:
                self._verbindung = _SockVerbindung(self._sock)
            v = self._verbindung
            self._sock.settimeout(max(zeit, 0.1))
            daten = json.dumps(koerper).encode() if koerper is not None else None
            kopf = {"Content-Type": "application/json"} if daten is not None else {}
            try:
                v.request(methode, pfad, body=daten, headers=kopf)
                antwort = v.getresponse()
                roh = antwort.read()
                if antwort.will_close:
                    raise http.client.RemoteDisconnected("bw schließt die Verbindung")
            except (OSError, http.client.HTTPException) as e:
                # Nach Zeitüberschreitung oder Abbruch ist die Zuordnung Anfrage/Antwort
                # nicht mehr sicher: bw beenden (Schlüssel weg), beim nächsten Mal neu starten.
                self.beenden()
                raise BwFehler(tr("Keine Antwort von bw")) from e
            finally:
                daten = None  # noqa: F841
            try:
                erg = json.loads(roh)
            except ValueError as e:
                raise BwFehler(tr("Unerwartete Antwort von bw")) from e
            finally:
                roh = None  # noqa: F841
            if not erg.get("success", False):
                raise BwFehler(_kurz(erg.get("message") or tr("Fehler")))
            return erg.get("data") or {}

    # --- Tresor -------------------------------------------------------------
    def status(self) -> dict:
        """{'status': 'unauthenticated'|'locked'|'unlocked', 'serverUrl': ..., 'userEmail': ...}

        bw serve startet nur mit angemeldetem Konto („You are not logged in“).
        Ohne Anmeldung daher einmal `bw status` direkt fragen.
        """
        try:
            self.starten()
            return self._anfrage("GET", "/status").get("template") or {}
        except BwFehlt:
            raise
        except BwFehler as e:
            st = self._cli_status()
            if st.get("status") == "unauthenticated":
                return st
            raise e

    def _cli_status(self) -> dict:
        aus = self._cli(["status"])
        for zeile in reversed(aus.splitlines()):
            if zeile.strip().startswith("{"):
                try:
                    return json.loads(zeile)
                except ValueError:
                    break
        raise BwFehler(tr("Unerwartete Antwort von »bw status«"))

    def abmelden(self) -> None:
        """Konto in diesem Profil abmelden (danach neue Anmeldung, ggf. anderer Server)."""
        self.beenden()
        try:
            self._cli(["logout"])
        except BwFehler as e:
            if "not logged in" not in str(e).lower():
                raise

    def entsperren(self, passwort: str) -> None:
        nr = self._sperr_nr
        self.starten()
        self._anfrage("POST", "/unlock", {"password": passwort})
        if nr != self._sperr_nr:
            # während des Entsperrens gesperrt (Bildschirmsperre/Ruhezustand): Schlüssel sofort wieder weg
            self.sperren()
            raise BwFehler(tr("Tresor wurde währenddessen gesperrt"))
        self.entsperrt = True

    def synchronisieren(self) -> None:
        self._anfrage("POST", "/sync", zeit=60)

    def ordner(self) -> dict[str, str]:
        """Ordner-ID → Name (leer, wenn bw keine Liste liefert)."""
        try:
            liste = self._anfrage("GET", "/list/object/folders").get("data") or []
        except BwFehler:
            return {}
        return {f["id"]: f.get("name") or "" for f in liste if isinstance(f, dict) and f.get("id")}

    def eintraege(self) -> list[dict]:
        for versuch in range(NACHFRAGEN + 1):
            daten = self._anfrage("GET", "/list/object/items").get("data")
            if daten != [] or versuch == NACHFRAGEN:
                break
            time.sleep(NACHFRAGE_PAUSE_S)
        if not isinstance(daten, list):
            raise BwFehler(tr("Unerwartete Antwort von bw"))
        namen = self.ordner()
        for it in daten:
            if isinstance(it, dict) and it.get("folderId"):
                # unbekannter Name (Liste fehlgeschlagen/neu): „?“ = hat einen Ordner, nie umsortieren
                it["_ordner"] = namen.get(it["folderId"]) or "?"
        return daten

    def sperren(self) -> None:
        """Sofort sperren: bw-Prozess beenden (damit ist der Schlüssel aus dem Speicher).

        Wartet nicht auf laufende Anfragen – der Prozess wird ohne die Sperre
        beendet; eine laufende Anfrage scheitert dann einfach.
        """
        self._sperr_nr += 1
        self.entsperrt = False
        self._prozess_toeten()
        if self._sperre.acquire(blocking=False):
            try:
                self._aufraeumen()
            finally:
                self._sperre.release()

    def _prozess_toeten(self) -> None:
        p = self._prozess
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(2)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(2)

    def _aufraeumen(self) -> None:
        self._prozess = None
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._verbindung = None

    def beenden(self) -> None:
        self._sperr_nr += 1
        self.entsperrt = False
        self._prozess_toeten()
        with self._sperre:
            self._aufraeumen()
