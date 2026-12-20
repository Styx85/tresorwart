"""Browser (Firefox, Chromium) und GNOME-Schlüsselbund als Haupttresor.

`LokalClient` hat dieselbe Schnittstelle wie BwClient/KeePassClient (entsperren, eintraege …),
`LokalZiel` dieselben Schreib-Aktionen wie die anderen Ziele (ohne Zusammenführen – Browser
kennen keine Zusatzfelder für alte Passwörter).

Grundsätze wie bei KeePass:
- Geschrieben wird nur bei geschlossenem Browser, atomar (Firefox: logins.json; Chromium:
  „Login Data“ per SQLite), mit dem vorherigen Stand im Arbeitsspeicher für „Rückgängig“ –
  das nur greift, wenn die Datei seitdem nicht anderswo geändert wurde.
- Firefox verschlüsselt in einem eigenen NSS-Prozess (Klartext nur über die Pipe); im
  Hauptprozess kommen von Firefox nur Prüfwerte (SHA-1) und Stärke an.
- Browser führen keinen Passwortverlauf: das alte Passwort gibt es nach „Ersetzen“ nur bis zum
  Sperren (Rückgängig).
- Im Schlüsselbund werden nur Web-Formular-Passwörter (Schema wie GNOME Web) angelegt/geändert,
  nie Zugangsdaten von Programmen – und nur, wenn der Dienst wirklich gnome-keyring ist.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from tresorwart import fremdquellen
from tresorwart.bwclient import BwFehler, FalschesPasswort, SchonVorhanden
from tresorwart.einstellungen import ART_CHROMIUM, ART_FIREFOX, ART_SCHLUESSELBUND, ARTEN_LOKAL, Profil
from tresorwart.fremdquellen import HauptpasswortNoetig, Quelle, QuelleFehler
from tresorwart.i18n import tr
from tresorwart.schreiben import Aktion, Uebernahme, Ziel, _atomar_schreiben, _erwartet_pruefen, _hash, _sha1

SCHEMA_FORMULAR = "org.epiphany.FormPassword"


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if dt else None


_LDH = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?")


_NICHT_GEHOLT = object()


def _origin(uris: list[str]) -> str | None:
    """scheme://host[:port] wie Browser es speichern (Standard-Port weg, IPv6 in Klammern, IDN als Punycode)."""
    for u in uris or []:
        try:
            roh = u.strip()
            # Browser lesen „\“ als „/“, Python nicht: https://evil.example\@bank.example wäre sonst bank.example
            if "\\" in roh or any(z.isspace() or ord(z) < 0x20 for z in roh):
                continue
            t = urlsplit(roh)
            host, port = t.hostname, t.port
            if t.scheme not in ("http", "https") or not host:
                continue
            if ":" in host:
                host = f"[{host}]"
            elif not host.isascii():
                try:                               # wie Browser: UTS46, nicht übergangsweise (ß bleibt ß)
                    import idna
                    host = idna.encode(host, uts46=True, transitional=False).decode("ascii")
                except ImportError:
                    if any(z in host for z in "ßς\u200c\u200d"):
                        continue                   # alte Kodierung würde ß zu ss machen
                    host = host.encode("idna").decode("ascii")
        except Exception:  # noqa: BLE001 – ValueError, UnicodeError, idna.IDNAError
            continue
        if not host.startswith("[") and not _LDH.fullmatch(host):
            continue                               # nur Buchstaben, Ziffern, „-“ und Punkte
        if port and port != {"http": 80, "https": 443}[t.scheme]:
            return f"{t.scheme}://{host}:{port}"
        return f"{t.scheme}://{host}"
    return None


def quelle_fuer(profil: Profil) -> Quelle:
    name = profil.titel
    return Quelle(profil.art, name, profil.datei if profil.art != ART_SCHLUESSELBUND else "",
                  app=profil.browser_app)


def ist_selber_speicher(q: Quelle, profil: Profil) -> bool:
    """Ist die gefundene Quelle der Speicher dieses (lokalen) Kontos?"""
    if profil.art not in ARTEN_LOKAL or q.art != profil.art:
        return False
    if q.art == ART_SCHLUESSELBUND:
        return True
    try:
        datei = os.path.expanduser(profil.datei)
        return os.path.realpath(os.path.expanduser(q.pfad)) == os.path.realpath(datei) \
            or os.path.samefile(os.path.expanduser(q.pfad), datei)
    except OSError:
        return False


# ============================================================================ Lesen
class LokalClient:
    def __init__(self, art: str, pfad: str = "", app: str = "", name: str = ""):
        if art not in ARTEN_LOKAL:
            raise ValueError(art)
        self.art = art
        self.datei = os.path.expanduser(pfad or "")
        self.quelle = Quelle(art, name or art, self.datei if art != ART_SCHLUESSELBUND else "", app=app)
        self._hp: str | None = None          # Firefox-Hauptpasswort (zum Schreiben), nur im RAM
        self._sperre = threading.Lock()
        self.entsperrt = False
        self._sperr_nr = 0          # jedes Sperren zählt hoch: ein langsames Entsperren danach verfällt

    @classmethod
    def aus_profil(cls, profil: Profil) -> "LokalClient":
        return cls(profil.art, profil.datei, profil.browser_app, profil.titel)

    @property
    def braucht_passwort(self) -> bool:
        return self.art == ART_FIREFOX

    # --- wie BwClient --------------------------------------------------------
    def status(self) -> dict:
        eingerichtet = bool(self.datei) or self.art == ART_SCHLUESSELBUND
        return {"status": "unlocked" if self.entsperrt else ("locked" if eingerichtet else "unauthenticated"),
                "datei": self.datei, "art": self.art}

    def starten(self) -> None:
        pass

    def _pruefen_da(self):
        if self.art == ART_FIREFOX and not (Path(self.datei) / "logins.json").is_file():
            raise BwFehler(tr("Firefox-Profil nicht gefunden (logins.json fehlt)"))
        if self.art == ART_CHROMIUM and not (Path(self.datei) / "Login Data").is_file():
            raise BwFehler(tr("Browser-Profil nicht gefunden („Login Data“ fehlt)"))

    def entsperren(self, passwort: str) -> None:
        with self._sperre:
            nr = self._sperr_nr
        self._pruefen_da()
        if self.art == ART_SCHLUESSELBUND:
            from tresorwart.bereinigen import _nur_gnome_keyring
            try:
                _nur_gnome_keyring()     # bei KeePassXC/KWallet wäre der „Schlüsselbund“ deren Datenbank
            except QuelleFehler as e:
                raise BwFehler(str(e)) from e
        try:
            self._lesen(passwort or None).clear()
        except HauptpasswortNoetig as e:
            raise FalschesPasswort(tr("Firefox-Hauptpasswort falsch") if passwort
                                   else tr("Firefox-Hauptpasswort nötig")) from e
        except QuelleFehler as e:
            raise BwFehler(str(e)) from e
        with self._sperre:
            if nr != self._sperr_nr:        # während des Lesens gesperrt: verwerfen
                raise BwFehler(tr("Tresor wurde währenddessen gesperrt"))
            self._hp = (passwort or "") if self.art == ART_FIREFOX else None
            self.entsperrt = True

    def synchronisieren(self) -> None:
        if not self.entsperrt:
            raise BwFehler(tr("Tresor ist gesperrt"))

    def hauptpasswort(self) -> str | None:
        with self._sperre:
            if not self.entsperrt:
                raise BwFehler(tr("Tresor ist gesperrt"))
            return self._hp

    def _lesen(self, hp: str | None) -> list[dict]:
        """bw-artige Einträge. Firefox: nur Prüfwert + Stärke; sonst mit Passwort (wird von
        modell.aus_bw_liste danach geleert)."""
        q = self.quelle
        out: list[dict] = []
        if self.art == ART_FIREFOX:
            for e in fremdquellen.firefox_lesen(q, hp):
                out.append(self._item(e.ref, e.host or e.uri, e.benutzer, None, [e.uri] if e.uri else [],
                                      e.geaendert, sha1=e.pw_sha1, staerke=e.staerke))
        elif self.art == ART_CHROMIUM:
            zeilen, _n, _g = fremdquellen.chromium_zeilen(q)
            try:
                for uri, benutzer, pw, geaendert, ref, _belegt, _notiz in zeilen:
                    out.append(self._item(ref, urlsplit(uri).hostname or uri, benutzer, pw, [uri] if uri else [],
                                          geaendert))
            finally:
                zeilen.clear()
        else:
            roh = fremdquellen.schluesselbund_rohdaten()
            try:
                for label, attrs, geheimnis, geaendert, pfad in roh:
                    if not fremdquellen.ist_schluesselbund_zugang(label, attrs, geheimnis):
                        continue
                    benutzer = next((attrs[k] for k in fremdquellen._BENUTZER_ATTRIBUTE if attrs.get(k)), "")
                    uri = fremdquellen._uri_aus_attributen(attrs)
                    out.append(self._item(pfad, label or uri, benutzer, geheimnis, [uri] if uri else [], geaendert))
            finally:
                roh.clear()
        return out

    @staticmethod
    def _item(ref, name, benutzer, pw, uris, geaendert, sha1=None, staerke=None) -> dict:
        login = {"username": benutzer or "", "password": pw, "uris": [{"uri": u} for u in uris],
                 # Browser und Schlüsselbund unterscheiden nicht zwischen Passwortänderung und Import
                 "passwordRevisionDate": _iso(geaendert), "_datum_belegt": False}
        if sha1:
            login["_sha1"], login["_staerke"] = sha1, staerke
        return {"id": ref, "type": 1, "name": name or "", "login": login, "revisionDate": _iso(geaendert)}

    def eintraege(self) -> list[dict]:
        hp = self.hauptpasswort()
        try:
            return self._lesen(hp)
        except HauptpasswortNoetig as e:
            raise BwFehler(tr("Firefox-Hauptpasswort wurde geändert – bitte neu entsperren")) from e
        except QuelleFehler as e:
            raise BwFehler(str(e)) from e

    def sperren(self) -> None:
        with self._sperre:
            self._sperr_nr += 1
            self._hp = None
            self.entsperrt = False

    def beenden(self) -> None:
        self.sperren()

    def abmelden(self) -> None:
        self.sperren()


# ============================================================================ Schreiben
def _jetzt_ms() -> int:
    return int(time.time() * 1000)


def _webkit_jetzt() -> int:
    return int((time.time() + 11644473600) * 1_000_000)


def _datei_hash(p) -> str:
    with open(p, "rb") as f:
        return _hash(f.read())


def _chromium_verschluesseln(text: str, kopf: bytes, schluessel: bytes) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    p = padding.PKCS7(128).padder()
    roh = p.update(text.encode("utf-8")) + p.finalize()
    v = Cipher(algorithms.AES(schluessel), modes.CBC(b" " * 16)).encryptor()
    return kopf + v.update(roh) + v.finalize()


class LokalZiel(Ziel):
    art = "lokal"
    kann_zusammenfuehren = False
    nur_zugangsdaten = True        # Notizen/TOTP/Zusatzfelder gehen nicht mit

    def __init__(self, client: LokalClient):
        super().__init__()
        self.c = client
        self._v11_vorab = _NICHT_GEHOLT

    # --------------------------------------------------------------- gemeinsam
    def _vorher(self):
        if not self.c.entsperrt:
            raise BwFehler(tr("Tresor ist gesperrt"))
        from tresorwart.bereinigen import laeuft
        grund = laeuft(self.c.quelle)
        if grund:
            raise BwFehler(grund)

    def uebernehmen(self, u: Uebernahme) -> Aktion:
        try:
            self._vorher()
            if self.c.art == ART_FIREFOX:
                return self._ff_neu(u)
            if self.c.art == ART_CHROMIUM:
                return self._cr_neu(u)
            return self._kb_neu(u)
        except HauptpasswortNoetig as e:      # betrifft den Haupttresor, nicht die Quelle
            raise BwFehler(tr("Firefox-Hauptpasswort wurde geändert – bitte Tresorwart sperren und neu entsperren")) from e
        finally:
            u.leeren()

    def passwort_ersetzen(self, item_id: str, neues_pw: str, zusatz_uris: list[str] | None = None,
                          erwartet_sha1: str | None = None) -> Aktion:
        self._vorher()
        if not neues_pw:
            raise BwFehler(tr("Leeres Passwort – nichts geändert"))
        if self.c.art == ART_FIREFOX:
            try:
                return self._ff_ersetzen(item_id, neues_pw, erwartet_sha1)
            except HauptpasswortNoetig as e:
                raise BwFehler(tr("Firefox-Hauptpasswort wurde geändert – bitte Tresorwart sperren und neu "
                                  "entsperren")) from e
        if self.c.art == ART_CHROMIUM:
            return self._cr_ersetzen(item_id, neues_pw, erwartet_sha1)
        return self._kb_ersetzen(item_id, neues_pw, erwartet_sha1)

    def zusammenfuehren_pruefen(self, behalten_id: str, weg_ids: list[str]):
        return self.zusammenfuehren(behalten_id, weg_ids)

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str], wahl=None, nur_ohne_konflikt=False) -> Aktion:
        raise BwFehler(tr("Zusammenführen geht nur bei Bitwarden und KeePass – im Browser bitte von Hand löschen"))

    def _zuruecknehmen(self, a: Aktion) -> None:
        if self.c.art == ART_SCHLUESSELBUND:
            return self._kb_zurueck(a)
        from tresorwart.bereinigen import laeuft
        grund = laeuft(self.c.quelle)
        if grund:
            raise BwFehler(grund)
        vorher = a.datei_vorher
        if not vorher:
            raise BwFehler(tr("Nichts mehr rückgängig zu machen (gesperrt)"))
        pfad = a.revision.get("datei", "")
        if not pfad or _datei_hash(pfad) != a.datei_nachher:
            raise BwFehler(tr("Datei wurde inzwischen geändert – Rückgängig nicht mehr möglich"))
        if self.c.art == ART_CHROMIUM:
            if any(os.path.exists(pfad + z) and os.path.getsize(pfad + z) > 0 for z in ("-wal", "-journal")):
                raise BwFehler(tr("Datenbank wird gerade benutzt – Rückgängig nicht möglich"))
            for z in ("-wal", "-shm", "-journal"):
                if os.path.exists(pfad + z):
                    os.unlink(pfad + z)
        _atomar_schreiben(pfad, vorher)

    # --------------------------------------------------------------- Firefox
    def _ff_aendern(self, aenderung, erwarteter_stand: str | None = None) -> tuple[str, bytes, str]:
        pfad = os.path.join(self.c.datei, "logins.json")
        with open(pfad, "rb") as f:
            vorher = f.read()
        if erwarteter_stand is not None and _hash(vorher) != erwarteter_stand:
            raise BwFehler(tr("logins.json wurde gerade geändert – nichts geschrieben"))
        daten = json.loads(vorher)
        text = aenderung(daten)
        from tresorwart.bereinigen import laeuft
        if laeuft(self.c.quelle):              # inzwischen gestartet: Firefox würde es überschreiben
            raise BwFehler(laeuft(self.c.quelle))
        with open(pfad, "rb") as f:
            if _hash(f.read()) != _hash(vorher):
                raise BwFehler(tr("logins.json wurde gerade geändert – nichts geschrieben"))
        if not self.c.entsperrt:                   # währenddessen gesperrt: nichts schreiben
            raise BwFehler(tr("Tresor wurde gesperrt – nichts geändert"))
        neu = json.dumps(daten, separators=(",", ":")).encode()
        _atomar_schreiben(pfad, neu)
        if laeuft(self.c.quelle):
            text += " – " + tr("Achtung: Firefox wurde gerade gestartet und überschreibt das evtl.; bitte prüfen")
        return text, vorher, pfad

    def _ff_neu(self, u: Uebernahme) -> Aktion:
        origin = _origin(u.uris)
        if not origin:
            raise BwFehler(tr("Firefox speichert nur Webadressen (http/https) – Zugang hat keine"))
        if not u.passwort:
            raise BwFehler(tr("Kein Passwort – nichts übernommen"))
        hp = self.c.hauptpasswort()
        for e in fremdquellen.firefox_lesen(self.c.quelle, hp):      # wie Firefox: keine Doppelten
            if _origin([e.uri]) == origin and (e.benutzer or "") == (u.benutzer or ""):
                raise SchonVorhanden(tr("Diesen Zugang gibt es in Firefox schon"))
        werte = fremdquellen.firefox_verschluesseln(self.c.quelle, self.c.hauptpasswort(), [u.benutzer or "",
                                                                                           u.passwort])
        guid = "{" + str(uuid.uuid4()) + "}"

        def aenderung(daten):
            logins = daten.setdefault("logins", [])
            nr = int(daten.get("nextId") or (max((lg.get("id") or 0 for lg in logins), default=0) + 1))
            jetzt = _jetzt_ms()
            logins.append({"id": nr, "hostname": origin, "httpRealm": None, "formSubmitURL": "",
                           "usernameField": "", "passwordField": "", "encryptedUsername": werte[0],
                           "encryptedPassword": werte[1], "guid": guid, "encType": 1, "timeCreated": jetzt,
                           "timeLastUsed": jetzt, "timePasswordChanged": jetzt, "timesUsed": 1,
                           "syncCounter": 1, "everSynced": False, "encryptedUnknownFields": None})
            daten["nextId"] = nr + 1
            return tr("„{adresse}“ in Firefox angelegt").format(adresse=origin)
        text, vorher, pfad = self._ff_aendern(aenderung)
        return self._merken(Aktion("neu", text, neu_id=guid, datei_vorher=vorher,
                                   datei_nachher=_datei_hash(pfad), revision={"datei": pfad}))

    def _ff_ersetzen(self, guid: str, neues_pw: str, erwartet_sha1: str | None = None) -> Aktion:
        hp = self.c.hauptpasswort()
        if erwartet_sha1 is not None:
            # aktuellen Prüfwert frisch lesen; _ff_aendern stellt danach per Datei-Hash sicher, dass sich
            # zwischen dieser Prüfung und dem Schreiben nichts mehr ändert
            stand_vorher = _datei_hash(os.path.join(self.c.datei, "logins.json"))
            jetzt = {e.ref: e.pw_sha1 for e in fremdquellen.firefox_lesen(self.c.quelle, hp)}
            if guid not in jetzt:
                raise BwFehler(tr("Eintrag nicht gefunden – bitte neu einlesen"))
            if (jetzt[guid] or "").upper() != erwartet_sha1.upper():
                raise BwFehler(tr("Das Passwort im Haupttresor wurde inzwischen geändert – bitte neu einlesen"))
        else:
            stand_vorher = None
        wert = fremdquellen.firefox_verschluesseln(self.c.quelle, hp, [neues_pw])[0]

        def aenderung(daten):
            for lg in daten.get("logins", []):
                if (lg.get("guid") or str(lg.get("id") or "")) == guid:
                    lg["encryptedPassword"] = wert
                    lg["timePasswordChanged"] = _jetzt_ms()
                    lg["syncCounter"] = int(lg.get("syncCounter") or 0) + 1
                    adresse = lg.get("hostname") or guid
                    return tr("Passwort für „{adresse}“ in Firefox ersetzt").format(adresse=adresse)
            raise BwFehler(tr("Eintrag nicht gefunden – bitte neu einlesen"))
        text, vorher, pfad = self._ff_aendern(aenderung, erwarteter_stand=stand_vorher)
        return self._merken(Aktion("ersetzt", text, datei_vorher=vorher, datei_nachher=_datei_hash(pfad),
                                   revision={"datei": pfad}))

    # --------------------------------------------------------------- Chromium
    def _cr_schluessel(self, con) -> tuple[bytes, bytes]:
        """Schlüssel zum Verschlüsseln eines neuen Passworts – so, wie der Browser selbst speichert.

        - Liegen schon Einträge da und alle mit dem festen Schlüssel „peanuts“ (v10), läuft der
          Browser ohne Schlüsselbund (--password-store=basic): dabei bleiben, sonst kann er die
          neuen Einträge nicht lesen.
        - Sonst den Browser-Schlüssel aus dem Schlüsselbund (v11). Fehlt er, nichts schreiben – auch
          bei leerer Datenbank: ein Passwort mit dem öffentlich bekannten Schlüssel wäre praktisch
          Klartext."""
        werte = {bytes(r[0] or b"")[:3] for r in con.execute("SELECT password_value FROM logins")}
        werte.discard(b"")                        # „Nie speichern“-Zeilen haben kein Passwort
        if werte and werte <= {b"v10"}:
            return b"v10", fremdquellen._chromium_schluessel(b"peanuts")
        v11 = self._cr_v11()
        if v11 is not None:
            return b"v11", fremdquellen._chromium_schluessel(v11)
        raise BwFehler(tr("Schlüssel des Browsers im Schlüsselbund nicht gefunden (Schlüsselbund gesperrt? "
                          "Browser noch nie gestartet?) – ohne ihn wird nichts gespeichert"))

    def _cr_v11(self) -> bytes | None:
        """Browser-Schlüssel aus dem Schlüsselbund – vor der Schreibsperre geholt (die Abfrage kann
        eine Entsperr-Abfrage zeigen; solange darf die Datenbank nicht gesperrt sein)."""
        if self._v11_vorab is not _NICHT_GEHOLT:
            return self._v11_vorab
        return fremdquellen._chromium_v11_passwort(self.c.quelle.app)

    def _cr_aendern(self, dateiname: str, arbeit) -> Aktion:
        """Änderung in einer Transaktion. Vor dem Commit genügt bei Fehlern ein Rollback (die Datei
        bleibt unberührt). Ist die Datenbank gesperrt, läuft der Browser – dann nichts anfassen."""
        from tresorwart.bereinigen import laeuft
        pfad = os.path.join(self.c.datei, dateiname)
        if dateiname not in ("Login Data", "Login Data For Account") or not os.path.isfile(pfad):
            raise BwFehler(tr("Ungültiger Eintrag"))
        if os.path.exists(pfad + "-journal") and os.path.getsize(pfad + "-journal") > 0:
            raise BwFehler(tr("Datenbank wird gerade benutzt – bitte den Browser ganz schließen"))
        laeuft_text = tr("Datenbank ist in Benutzung – bitte den Browser ganz schließen")
        self._v11_vorab = _NICHT_GEHOLT
        try:
            return self._cr_aendern_gesperrt(pfad, arbeit, laeuft, laeuft_text)
        finally:
            self._v11_vorab = _NICHT_GEHOLT        # Schlüssel nicht länger als nötig halten

    def _cr_aendern_gesperrt(self, pfad: str, arbeit, laeuft, laeuft_text: str) -> Aktion:
        try:                                       # nur lesen, ohne Sperre: braucht es den Schlüssel?
            lesen = sqlite3.connect(Path(os.path.abspath(pfad)).as_uri() + "?mode=ro", uri=True, timeout=0)
            try:
                werte = {bytes(r[0] or b"")[:3] for r in lesen.execute("SELECT password_value FROM logins")}
            finally:
                lesen.close()
            werte.discard(b"")
            if not werte or b"v11" in werte:
                self._v11_vorab = fremdquellen._chromium_v11_passwort(self.c.quelle.app)
        except sqlite3.Error:
            pass                                   # dann eben unter der Sperre nachschlagen

        def checkpoint(con):
            busy = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if busy and busy[0]:
                raise BwFehler(laeuft_text)
        try:
            con = sqlite3.connect(pfad, timeout=0)
            try:
                checkpoint(con)
                con.execute("BEGIN IMMEDIATE")          # Schreibsperre sofort – oder Fehler, nichts geändert
                try:
                    # Stand erst unter der Sperre sichern; liegt noch etwas im WAL, schreibt gerade jemand
                    if os.path.exists(pfad + "-wal") and os.path.getsize(pfad + "-wal") > 0:
                        raise BwFehler(laeuft_text)
                    with open(pfad, "rb") as f:
                        vorher = f.read()
                    a = arbeit(con)
                    if laeuft(self.c.quelle):
                        raise BwFehler(laeuft(self.c.quelle))
                    if not self.c.entsperrt:            # währenddessen gesperrt: nichts festschreiben
                        raise BwFehler(tr("Tresor wurde gesperrt – nichts geändert"))
                except BaseException:
                    con.rollback()
                    raise
                con.commit()
                try:
                    checkpoint(con)
                except BwFehler as e:
                    raise BwFehler(tr("Gespeichert, aber der Browser wurde gerade gestartet – Rückgängig ist "
                                      "nicht möglich; bitte im Browser prüfen")) from e
            finally:
                con.close()
        except sqlite3.IntegrityError as e:
            raise SchonVorhanden(tr("Diesen Zugang gibt es im Browser schon")) from e
        except sqlite3.OperationalError as e:
            if "locked" in str(e) or "busy" in str(e):
                raise BwFehler(laeuft_text) from e
            raise BwFehler(tr("Datenbank nicht änderbar ({fehlerart})").format(fehlerart=type(e).__name__)) from e
        except sqlite3.Error as e:
            raise BwFehler(tr("Datenbank nicht änderbar ({fehlerart})").format(fehlerart=type(e).__name__)) from e
        a.datei_vorher, a.datei_nachher, a.revision = vorher, _datei_hash(pfad), {"datei": pfad}
        return self._merken(a)

    def _cr_neu(self, u: Uebernahme) -> Aktion:
        origin = _origin(u.uris)
        if not origin:
            raise BwFehler(tr("Der Browser speichert nur Webadressen (http/https) – Zugang hat keine"))
        if not u.passwort:
            raise BwFehler(tr("Kein Passwort – nichts übernommen"))
        pw, benutzer = u.passwort, u.benutzer or ""

        def arbeit(con):
            kopf, schl = self._cr_schluessel(con)
            wert = _chromium_verschluesseln(pw, kopf, schl)
            if fremdquellen._chromium_entschluesseln(wert, {kopf: schl}) != pw:
                raise BwFehler(tr("Gegenprobe der Verschlüsselung fehlgeschlagen – nichts geschrieben"))
            jetzt = _webkit_jetzt()
            werte = {"origin_url": origin + "/", "action_url": "", "username_element": "",
                     "username_value": benutzer, "password_element": "", "password_value": wert,
                     "submit_element": "", "signon_realm": origin + "/", "date_created": jetzt,
                     "blacklisted_by_user": 0, "scheme": 0, "password_type": 0, "times_used": 0,
                     "date_last_used": 0, "date_password_modified": jetzt}
            spalten = []
            for _cid, name, typ, notnull, standard, pk in con.execute("PRAGMA table_info(logins)"):
                if pk:
                    continue
                if name in werte:
                    spalten.append((name, werte[name]))
                elif notnull and standard is None:
                    t = (typ or "").upper()
                    spalten.append((name, 0 if "INT" in t else (b"" if "BLOB" in t else "")))
            platz = ",".join("?" * len(spalten))
            namen = ",".join(f'"{n}"' for n, _ in spalten)
            cur = con.execute(f"INSERT INTO logins ({namen}) VALUES ({platz})",  # noqa: S608
                              [v for _, v in spalten])
            return Aktion("neu", tr("„{adresse}“ im Browser angelegt").format(adresse=origin),
                          neu_id=f"Login Data#{cur.lastrowid}")
        return self._cr_aendern("Login Data", arbeit)

    def _cr_ersetzen(self, ref: str, neues_pw: str, erwartet_sha1: str | None = None) -> Aktion:
        dateiname, _, rowid = ref.rpartition("#")
        if not rowid.isdigit():
            raise BwFehler(tr("Ungültiger Eintrag"))

        def arbeit(con):
            z = con.execute("SELECT origin_url, password_value FROM logins WHERE rowid = ?",
                            (int(rowid),)).fetchone()
            if z is None:
                raise BwFehler(tr("Eintrag nicht gefunden – bitte neu einlesen"))
            if erwartet_sha1 is not None:
                alt_wert = bytes(z[1] or b"")
                schluessel = {b"v10": fremdquellen._chromium_schluessel(b"peanuts")}
                if alt_wert[:3] == b"v11":
                    v11 = self._cr_v11()
                    if v11 is None:
                        raise BwFehler(tr("Schlüssel des Browsers im Schlüsselbund nicht gefunden – nichts geändert"))
                    schluessel[b"v11"] = fremdquellen._chromium_schluessel(v11)
                _erwartet_pruefen(fremdquellen._chromium_entschluesseln(alt_wert, schluessel), erwartet_sha1)
            kopf, schl = self._cr_schluessel(con)
            wert = _chromium_verschluesseln(neues_pw, kopf, schl)
            if fremdquellen._chromium_entschluesseln(wert, {kopf: schl}) != neues_pw:
                raise BwFehler(tr("Gegenprobe der Verschlüsselung fehlgeschlagen – nichts geschrieben"))
            spalten = {r[1] for r in con.execute("PRAGMA table_info(logins)")}
            setze = "password_value = ?" + (", date_password_modified = ?" if "date_password_modified" in spalten
                                            else "")
            werte = [wert] + ([_webkit_jetzt()] if "date_password_modified" in spalten else [])
            con.execute(f"UPDATE logins SET {setze} WHERE rowid = ?", werte + [int(rowid)])  # noqa: S608
            return Aktion("ersetzt", tr("Passwort für „{adresse}“ im Browser ersetzt").format(adresse=z[0]))
        return self._cr_aendern(dateiname, arbeit)

    # --------------------------------------------------------------- Schlüsselbund
    @staticmethod
    def _kb_secret():
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
        return Secret

    def _kb_dienst(self):
        from tresorwart.bereinigen import _nur_gnome_keyring
        Secret = self._kb_secret()
        try:
            _nur_gnome_keyring()
        except QuelleFehler as e:
            raise BwFehler(str(e)) from e
        # die geteilte Verbindung hält Sammlungen/Einträge im Zwischenspeicher – frisch verbinden
        Secret.Service.disconnect()
        return Secret, Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS,
                                               None)

    def _kb_item(self, pfad: str):
        Secret, dienst = self._kb_dienst()
        for sammlung in dienst.get_collections() or []:
            if not pfad.startswith(sammlung.get_object_path() + "/"):
                continue
            if sammlung.get_locked():
                raise BwFehler(tr("Schlüsselbund ist gesperrt"))
            sammlung.load_items_sync(None)
            for item in sammlung.get_items() or []:
                if item.get_object_path() == pfad:
                    item.load_secret_sync(None)
                    return Secret, item
        raise BwFehler(tr("Eintrag nicht mehr im Schlüsselbund – bitte neu einlesen"))

    def _kb_neu(self, u: Uebernahme) -> Aktion:
        if not u.passwort:
            raise BwFehler(tr("Kein Passwort – nichts übernommen"))
        Secret, dienst = self._kb_dienst()
        origin = _origin(u.uris) or (u.uris[0] if u.uris else "")
        schema = Secret.Schema.new(SCHEMA_FORMULAR, Secret.SchemaFlags.NONE,
                                   {k: Secret.SchemaAttributeType.STRING for k in
                                    ("id", "uri", "target_origin", "form_username", "form_password", "username",
                                     "server_time_modified")})
        attrs = {"id": "{" + str(uuid.uuid4()) + "}", "uri": origin, "target_origin": origin, "form_username": "",
                 "form_password": "", "username": u.benutzer or "", "server_time_modified": "0"}
        sammlung = Secret.Collection.for_alias_sync(dienst, "default", Secret.CollectionFlags.NONE, None)
        if sammlung is None or sammlung.get_locked():
            raise BwFehler(tr("Standard-Schlüsselbund nicht da oder gesperrt"))
        # Bezeichnung des neuen Schlüsselbund-Eintrags (sichtbar z. B. in „Passwörter und Verschlüsselung“)
        label = (tr("Passwort für {benutzer} auf {adresse}").format(benutzer=u.benutzer, adresse=origin)
                 if u.benutzer else tr("Passwort für {adresse}").format(adresse=origin or u.name))
        if not self.c.entsperrt:
            raise BwFehler(tr("Tresor wurde gesperrt – nichts geändert"))
        Secret.Item.create_sync(sammlung, schema, attrs, label, Secret.Value.new(u.passwort, -1, "text/plain"),
                                Secret.ItemCreateFlags.NONE, None)
        # über den Alias angelegt: echten Pfad (wie beim Lesen) über die eigene ID suchen
        treffer = dienst.search_sync(schema, {"id": attrs["id"]}, Secret.SearchFlags.ALL, None) or []
        pfade = {t.get_object_path() for t in treffer if "/aliases/" not in t.get_object_path()}
        pfad = pfade.pop() if len(pfade) == 1 else None
        if pfad is None:
            raise BwFehler(tr("Eintrag angelegt, aber nicht wiedergefunden – bitte im Schlüsselbund prüfen"))
        return self._merken(Aktion("neu", tr("„{adresse}“ im Schlüsselbund angelegt").format(adresse=origin or u.name),
                                   neu_id=pfad,
                                   revision={"sha": hashlib.sha256(u.passwort.encode()).hexdigest()}))

    def _kb_ersetzen(self, pfad: str, neues_pw: str, erwartet_sha1: str | None = None) -> Aktion:
        Secret, item = self._kb_item(pfad)
        schema = dict(item.get_attributes() or {}).get("xdg:schema", "")
        if schema not in fremdquellen.SCHLUESSELBUND_LOESCHBAR:
            raise BwFehler(tr("Zugang eines Programms – bitte im Programm selbst ändern"))
        wert = item.get_secret()
        alt = wert.get_text() if wert is not None else None
        if alt is None:
            raise BwFehler(tr("Eintrag ist kein Passwort"))
        _erwartet_pruefen(alt, erwartet_sha1)
        if alt == neues_pw:
            raise BwFehler(tr("Passwort ist schon gleich"))
        if not self.c.entsperrt:
            raise BwFehler(tr("Tresor wurde gesperrt – nichts geändert"))
        item.set_secret_sync(Secret.Value.new(neues_pw, -1, "text/plain"), None)
        return self._merken(Aktion("ersetzt", tr("Passwort von „{bezeichnung}“ ersetzt").format(
                                       bezeichnung=item.get_label()), neu_id=pfad,
                                   vorher=[{"passwort": alt}],
                                   revision={"sha": hashlib.sha256(neues_pw.encode()).hexdigest()}))

    def _kb_zurueck(self, a: Aktion) -> None:
        Secret, item = self._kb_item(a.neu_id or "")
        wert = item.get_secret()
        jetzt = wert.get_text() if wert is not None else None
        if jetzt is None or hashlib.sha256(jetzt.encode()).hexdigest() != a.revision.get("sha"):
            raise BwFehler(tr("Eintrag wurde inzwischen geändert – Rückgängig nicht mehr möglich"))
        if a.art == "neu":
            item.delete_sync(None)
            return
        alt = a.vorher[0]["passwort"] if a.vorher else None
        if not alt:
            raise BwFehler(tr("Nichts mehr rückgängig zu machen (gesperrt)"))
        item.set_secret_sync(Secret.Value.new(alt, -1, "text/plain"), None)
