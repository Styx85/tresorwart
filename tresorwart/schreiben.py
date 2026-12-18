"""In den Haupttresor schreiben – Bitwarden/Vaultwarden (über `bw serve`) oder eine
KeePass-Datei. `ziel_fuer(client)` liefert das passende Ziel; beide haben dieselben Aktionen.

Jede Aktion wird erst nach Bestätigung in der Oberfläche ausgeführt und sofort ins Journal
eingetragen, sobald sie den Tresor verändert hat (auch wenn danach etwas scheitert). Für
„Rückgängig“ hält das Journal den vorherigen Stand **nur im Arbeitsspeicher** (er enthält
Passwörter) und wird beim Sperren geleert. Rückgängig gilt nur für die letzten Aktionen in
umgekehrter Reihenfolge und nie, wenn der Eintrag (bzw. die KeePass-Datei) inzwischen anderswo
geändert wurde. Gelöschte Einträge gehen in den Papierkorb, nie endgültig weg.
"""

from __future__ import annotations

import copy
import hashlib
import os
import tempfile
import threading
from dataclasses import dataclass, field

from tresorwart.bwclient import BwFehler, SchonVorhanden  # noqa: F401 (SchonVorhanden für Aufrufer)
from tresorwart.i18n import ntr, tr

FELD_DUBLETTE = "Altes Passwort (Dublette)"


@dataclass
class Uebernahme:
    """Daten für einen neuen Eintrag – frisch aus dem Nebenspeicher gelesen, nur kurz gehalten."""
    name: str
    benutzer: str
    passwort: str = field(repr=False)
    uris: list[str] = field(default_factory=list)
    totp: str | None = field(default=None, repr=False)
    notizen: str | None = field(default=None, repr=False)

    def leeren(self):
        self.passwort = ""
        self.totp = None
        self.notizen = None


@dataclass
class Aktion:
    art: str                       # "neu" | "ersetzt" | "zusammengefuehrt"
    text: str                      # für Anzeige, ohne Geheimnisse
    neu_id: str | None = None      # angelegter Eintrag
    vorher: list[dict] = field(default_factory=list, repr=False)    # alte Stände (Bitwarden, nur RAM)
    geloescht: list[str] = field(default_factory=list)              # in den Papierkorb verschobene IDs
    revision: dict[str, str] = field(default_factory=dict)          # Bitwarden: revisionDate nach dem Schreiben
    datei_vorher: bytes = field(default=b"", repr=False)            # KeePass: verschlüsselter Inhalt vorher
    datei_nachher: str = ""                                         # KeePass: SHA-256 nach dem Schreiben
    nr: int = 0


def _vergessen(d) -> None:
    """Geheime Teile einer bw-Antwort sofort verwerfen."""
    if not isinstance(d, dict):
        return
    login = d.get("login")
    if isinstance(login, dict):
        login["password"] = login["totp"] = None
    d["fields"] = d["passwordHistory"] = d["notes"] = None


def _sha1(pw: str | None) -> str | None:
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper() if pw else None   # noqa: S324 – Prüfwert


def _erwartet_pruefen(aktuell: str | None, erwartet_sha1: str | None) -> None:
    if erwartet_sha1 is not None and _sha1(aktuell) != erwartet_sha1.upper():
        raise BwFehler(tr("Das Passwort im Haupttresor wurde inzwischen geändert – bitte neu einlesen"))


def _geteilt_pruefen(item: dict) -> None:
    if item.get("organizationId"):
        raise BwFehler(tr("„{name}“ gehört einer Organisation (geteilter Eintrag) – bitte in "
                          "Bitwarden selbst ändern").format(name=item.get("name")))


def _uris(liste: list[str]) -> list[dict]:
    out, gesehen = [], set()
    for u in liste:
        if u and u not in gesehen:
            gesehen.add(u)
            out.append({"match": None, "uri": u})
    return out


JOURNAL_LAENGE = 20      # so viele Schritte bleiben rückgängig machbar (mit alten Passwörtern im Speicher)


class Ziel:
    """Gemeinsame Schnittstelle der Haupttresore, mit Journal für Rückgängig."""
    art = ""
    kann_zusammenfuehren = True
    nur_zugangsdaten = False       # True: Notizen/TOTP/Zusatzfelder gehen beim Übernehmen nicht mit

    def __init__(self):
        self._journal: list[Aktion] = []
        self._sperre = threading.Lock()
        self._nr = 0
        self._geleert = False

    def _merken(self, a: Aktion) -> Aktion:
        with self._sperre:
            if self._geleert:              # inzwischen gesperrt: nichts (mit Passwörtern) aufheben
                a.vorher.clear()
                a.datei_vorher = b""
                return a
            self._nr += 1
            a.nr = self._nr
            self._journal.append(a)
            for alt in self._journal[:-JOURNAL_LAENGE]:
                alt.vorher.clear()
                alt.datei_vorher = b""
            del self._journal[:-JOURNAL_LAENGE]
        return a

    @property
    def zaehler(self) -> int:
        with self._sperre:
            return self._nr

    def seit(self, nr: int) -> list[Aktion]:
        """Alle Aktionen nach Zählerstand nr (für Rückgängig nach Teil-Erfolg)."""
        with self._sperre:
            return [a for a in self._journal if a.nr > nr]

    @property
    def letzte(self) -> Aktion | None:
        with self._sperre:
            return self._journal[-1] if self._journal else None

    def leeren(self) -> None:
        """Beim Sperren: alte Stände (mit Passwörtern) vergessen."""
        with self._sperre:
            self._geleert = True
            for a in self._journal:
                a.vorher.clear()
                a.datei_vorher = b""
            self._journal.clear()

    def rueckgaengig(self, aktionen: list[Aktion] | None = None) -> str:
        """Die angegebenen Aktionen (Standard: die letzte) zurücknehmen – nur wenn sie die letzten
        im Journal sind; die jüngste zuerst."""
        with self._sperre:
            if not self._journal:
                raise BwFehler(tr("Nichts rückgängig zu machen"))
            aktionen = list(aktionen) if aktionen else [self._journal[-1]]
            ende = self._journal[-len(aktionen):]
            if len(ende) != len(aktionen) or any(x is not y for x, y in zip(ende, aktionen)):
                raise BwFehler(tr("Erst die späteren Änderungen rückgängig machen"))
        texte = []
        for a in reversed(aktionen):
            self._zuruecknehmen(a)
            with self._sperre:
                if self._journal and self._journal[-1] is a:
                    self._journal.pop()
            a.vorher.clear()
            a.datei_vorher = b""
            texte.append(a.text)
        if len(texte) == 1:
            return tr("Rückgängig: {aktion}").format(aktion=texte[0])
        return ntr("Rückgängig: {n} Änderung", "Rückgängig: {n} Änderungen", len(texte)).format(n=len(texte))

    def _zuruecknehmen(self, a: Aktion) -> None:
        raise NotImplementedError

    def uebernehmen(self, u: Uebernahme) -> Aktion:
        raise NotImplementedError

    def passwort_ersetzen(self, item_id: str, neues_pw: str, zusatz_uris: list[str] | None = None,
                          erwartet_sha1: str | None = None) -> Aktion:
        """erwartet_sha1: Prüfwert des Passworts, das beim Abgleich im Ziel stand. Steht dort
        inzwischen ein anderes (z. B. von Hand geändert), wird nichts überschrieben."""
        raise NotImplementedError

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str]) -> Aktion:
        raise NotImplementedError


def ziel_fuer(client) -> Ziel:
    from tresorwart.keepass import KeePassClient
    from tresorwart.lokaler_tresor import LokalClient, LokalZiel
    if isinstance(client, KeePassClient):
        return KeePassZiel(client)
    if isinstance(client, LokalClient):
        return LokalZiel(client)
    return Schreiber(client)


# ============================================================================ Bitwarden
_VERALTET = ("out of date", "resync the client")


class Schreiber(Ziel):
    """Bitwarden/Vaultwarden über `bw serve`. Den Passwortverlauf führt bw selbst (altes Passwort
    und entfernte verborgene Felder). Der Server lehnt Änderungen ab, deren revisionDate nicht mehr
    aktuell ist – darauf beruht die Sicherheit von Rückgängig."""
    art = "bitwarden"

    def __init__(self, bw):
        super().__init__()
        self.bw = bw
        self._sync_noetig = False

    # --------------------------------------------------------------- Grundlagen
    # bw serve liefert nach einem Schreibzugriff bis zum nächsten Sync den alten Stand aus dem
    # lokalen Zwischenspeicher – daher nach jedem Schreiben synchronisieren. Scheitert nur der
    # Sync, gilt das Schreiben trotzdem (es steht im Journal); vor dem nächsten Zugriff wird nachgeholt.
    def _vor(self) -> None:
        if self._sync_noetig:
            self.bw._anfrage("POST", "/sync", zeit=60)
            self._sync_noetig = False

    def _schreiben(self, methode: str, pfad: str, koerper: dict | None = None) -> dict:
        try:
            r = self.bw._anfrage(methode, pfad, koerper)
        except BwFehler as e:
            if any(t in str(e).lower() for t in _VERALTET):
                raise BwFehler(tr("Eintrag wurde inzwischen anderswo geändert – nichts verändert")) from e
            raise
        try:
            self.bw._anfrage("POST", "/sync", zeit=60)
        except Exception:  # noqa: BLE001 – Schreiben war erfolgreich
            self._sync_noetig = True
        return r if isinstance(r, dict) else {}

    def _hole(self, item_id: str) -> dict:
        return self.bw._anfrage("GET", f"/object/item/{item_id}")

    # --------------------------------------------------------------- Aktionen
    def uebernehmen(self, u: Uebernahme, ordner_id: str | None = None) -> Aktion:
        """Neuer Login-Eintrag im Haupttresor."""
        # Übersetzer: Name eines neuen Tresor-Eintrags ohne Namen, Adresse und Benutzer
        name = u.name or (u.uris[0] if u.uris else u.benutzer) or tr("Übernommen")
        item = {
            "type": 1, "name": name, "notes": u.notizen or None, "favorite": False, "folderId": ordner_id,
            "organizationId": None, "collectionIds": [], "fields": [], "reprompt": 0,
            "login": {"username": u.benutzer or None, "password": u.passwort or None,
                      "totp": u.totp or None, "uris": _uris(u.uris), "fido2Credentials": []},
        }
        try:
            self._vor()
            neu = self._schreiben("POST", "/object/item", item)
        finally:
            item["login"]["password"] = item["login"]["totp"] = item["notes"] = None
            u.leeren()
        i, rev = neu.get("id"), neu.get("revisionDate")
        _vergessen(neu)
        return self._merken(Aktion("neu", tr("„{name}“ angelegt").format(name=name), neu_id=i,
                                   revision={i: rev} if i else {}))

    def passwort_ersetzen(self, item_id: str, neues_pw: str, zusatz_uris: list[str] | None = None,
                          erwartet_sha1: str | None = None) -> Aktion:
        """Passwort im Haupttresor ersetzen; das alte legt bw im Passwortverlauf ab."""
        self._vor()
        item = self._hole(item_id)
        try:
            _geteilt_pruefen(item)
            _erwartet_pruefen((item.get("login") or {}).get("password"), erwartet_sha1)
        except BwFehler:
            _vergessen(item)
            raise
        vorher = copy.deepcopy(item)
        login = item.setdefault("login", {})
        if login.get("password") == neues_pw:
            login["password"] = None
            vorher.clear()
            raise BwFehler(tr("Passwort ist schon gleich"))
        login["password"] = neues_pw
        if zusatz_uris:
            vorhandene = [u.get("uri") for u in login.get("uris") or []]
            login["uris"] = (login.get("uris") or []) + _uris([u for u in zusatz_uris if u not in vorhandene])
        try:
            r = self._schreiben("PUT", f"/object/item/{item_id}", item)
        except BaseException:
            vorher.clear()
            raise
        finally:
            login["password"] = None
            item["passwordHistory"] = None
        rev = r.get("revisionDate")
        _vergessen(r)
        return self._merken(Aktion("ersetzt", tr("Passwort von „{name}“ ersetzt").format(name=item.get("name")),
                                   vorher=[vorher],
                                   revision={item_id: rev}))

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str]) -> Aktion:
        """Dubletten zusammenführen: Adressen, TOTP, Notizen und eigene Felder übernehmen, abweichende
        Passwörter als verborgene Felder „Altes Passwort (Dublette)“, die übrigen in den Papierkorb."""
        if not weg_ids or behalten_id in weg_ids:
            raise BwFehler(tr("Nichts zusammenzuführen"))
        self._vor()
        haupt = self._hole(behalten_id)
        andere = [self._hole(i) for i in weg_ids]
        try:
            for d in [haupt, *andere]:
                _geteilt_pruefen(d)
        except BwFehler:
            for d in [haupt, *andere]:
                _vergessen(d)
            raise
        for a in andere:
            if (a.get("login") or {}).get("fido2Credentials") or a.get("attachments"):
                raise BwFehler(tr("„{name}“ hat einen Passkey oder Anhang – bitte von Hand zusammenführen").format(
                    name=a.get("name")))
        vorher = [copy.deepcopy(haupt)] + [copy.deepcopy(a) for a in andere]
        login = haupt.setdefault("login", {})
        haupt_uris = [dict(u) for u in login.get("uris") or [] if u]      # Abgleich-Regeln (match) behalten
        uris = [u.get("uri") for u in haupt_uris]
        notizen = [haupt.get("notes")] if haupt.get("notes") else []
        felder = list(haupt.get("fields") or [])
        gesehen = {login.get("password")} | {f.get("value") for f in felder if f.get("type") == 1}
        feldnamen = {(f.get("name"), f.get("value")) for f in felder}
        for a in andere:
            al = a.get("login") or {}
            uris += [u.get("uri") for u in al.get("uris") or []]
            if not login.get("totp") and al.get("totp"):
                login["totp"] = al["totp"]
            pw = al.get("password")
            if pw and pw not in gesehen:
                gesehen.add(pw)
                felder.append({"name": FELD_DUBLETTE, "value": pw, "type": 1, "linkedId": None})
            for f in a.get("fields") or []:
                if (f.get("name"), f.get("value")) not in feldnamen and f.get("type") != 3:   # 3 = verknüpft
                    feldnamen.add((f.get("name"), f.get("value")))
                    felder.append(dict(f))
            if a.get("notes") and a["notes"] not in notizen:
                notizen.append(a["notes"])
        login["uris"] = haupt_uris + _uris([u for u in uris if u not in {h.get("uri") for h in haupt_uris}])
        haupt["fields"] = felder
        haupt["notes"] = "\n\n".join(notizen) or None
        try:
            r = self._schreiben("PUT", f"/object/item/{behalten_id}", haupt)
        except BaseException:
            for v in vorher:
                v.clear()
            raise
        finally:
            for d in [haupt, *andere]:
                (d.get("login") or {})["password"] = None
                d["passwordHistory"] = d["fields"] = None
            felder.clear()
        rev = r.get("revisionDate")
        _vergessen(r)
        # ab hier hat sich der Tresor verändert: sofort ins Journal, auch wenn das Löschen scheitert
        n = len(weg_ids)
        text = ntr("„{name}“ mit {n} Dublette zusammengeführt", "„{name}“ mit {n} Dublette(n) zusammengeführt",
                   n).format(name=haupt.get("name"), n=n)
        a = self._merken(Aktion("zusammengefuehrt", text, vorher=vorher, revision={behalten_id: rev}))
        for i in weg_ids:
            self._schreiben("DELETE", f"/object/item/{i}")
            a.geloescht.append(i)
        return a

    def _zuruecknehmen(self, a: Aktion) -> None:
        self._vor()
        # selbst prüfen (Vaultwarden duldet bis zu einer Sekunde Abweichung beim revisionDate)
        try:
            self.bw._anfrage("POST", "/sync", zeit=60)
        except BwFehler as e:
            raise BwFehler(tr("Abgleich mit dem Server fehlgeschlagen – Rückgängig nicht möglich")) from e
        for i, rev in a.revision.items():
            jetzt = self._hole(i)
            geaendert = jetzt.get("revisionDate") != rev
            _vergessen(jetzt)
            if geaendert:
                raise BwFehler(tr("Eintrag wurde inzwischen anderswo geändert – Rückgängig nicht möglich"))
        if a.art == "neu" and a.neu_id:
            self._schreiben("DELETE", f"/object/item/{a.neu_id}")
            return
        for alt in a.vorher:
            i = alt.get("id")
            if i in a.revision:
                # mit dem Stand nach unserem Schreiben – hat jemand anderes geändert, lehnt der Server ab
                r = self._schreiben("PUT", f"/object/item/{i}", {**alt, "revisionDate": a.revision[i]})
                self._revision_weitergeben(a, i, r.get("revisionDate"))
                _vergessen(r)
        for i in a.geloescht:
            self._schreiben("POST", f"/restore/item/{i}")
            try:
                jetzt = self._hole(i)
            except BwFehler:          # nur für die Buchführung älterer Aktionen
                continue
            self._revision_weitergeben(a, i, jetzt.get("revisionDate"))
            _vergessen(jetzt)

    def _revision_weitergeben(self, a: Aktion, item_id: str, rev: str | None) -> None:
        """Rückgängig hat den Eintrag neu geschrieben: ältere Aktionen auf denselben Eintrag
        kennen sonst nur den alten Stand und würden fälschlich „anderswo geändert“ melden."""
        if not rev:
            return
        with self._sperre:
            for x in self._journal:
                if x is not a and x.nr < a.nr and item_id in x.revision:
                    x.revision[item_id] = rev


# ============================================================================ KeePass
def _schreibfaehig() -> None:
    """Ältere pykeepass-Versionen verwenden beim Speichern mit transformed_key Zufallswerte
    (Master-Seed, IV) erneut – dann lieber nicht schreiben."""
    try:
        import pykeepass.pykeepass as m
    except ImportError as e:
        raise BwFehler(tr("pykeepass fehlt")) from e
    if not hasattr(m, "rotate_seeds"):
        raise BwFehler(tr("pykeepass ist zu alt zum Schreiben (mindestens 4.2 nötig)"))


def _atomar_schreiben(ziel: str, daten: bytes) -> None:
    """Neben die Datei schreiben (gleiche Rechte und Gruppe), fsync, umbenennen, Ordner fsync.

    Ist ziel eine Verknüpfung (z. B. in einen Nextcloud-/Syncthing-Ordner), wird die echte Datei
    ersetzt – nicht die Verknüpfung durch eine abgekoppelte Kopie. Bei harten Links würde das
    Umbenennen sie auftrennen: dann lieber gar nicht schreiben."""
    if not daten:
        raise BwFehler(tr("Interner Fehler: leere Datei – nichts geschrieben"))
    ziel = os.path.realpath(ziel)
    ordner = os.path.dirname(ziel)
    st = os.stat(ziel)
    if st.st_nlink > 1:
        raise BwFehler(tr("Die Datei hat mehrere harte Links – Tresorwart schreibt sie nicht (würde sie trennen)"))
    modus = st.st_mode & 0o777
    fd, tmp = tempfile.mkstemp(prefix=".tresorwart-", suffix=".tmp", dir=ordner)
    try:
        os.fchmod(fd, modus)
        if st.st_gid != os.fstat(fd).st_gid:      # Gruppe der neuen Datei (setgid-Ordner!) vergleichen
            try:
                os.fchown(fd, -1, st.st_gid)
            except OSError:
                modus &= ~0o070                    # fremde Gruppe nicht übernehmbar: ihr auch nichts geben
                os.fchmod(fd, modus)
        with os.fdopen(fd, "wb") as f:
            f.write(daten)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, ziel)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(ordner, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _hash(daten: bytes) -> str:
    return hashlib.sha256(daten).hexdigest()


class KeePassZiel(Ziel):
    """Schreibt in die geöffnete KeePass-Datei. Vor jeder Aktion wird die Datei neu eingelesen
    (falls KeePassXC sie geändert hat) und ihr verschlüsselter Inhalt im Arbeitsspeicher
    gemerkt – „Rückgängig“ schreibt genau diesen Stand zurück, aber nur, wenn die Datei seitdem
    von niemand anderem geändert wurde. Gespeichert wird atomar mit gleichen Dateirechten."""
    art = "keepass"

    def __init__(self, client):
        super().__init__()
        self.c = client

    # --------------------------------------------------------------- Grundlagen
    def _vorbereiten(self):
        _schreibfaehig()
        self.c.synchronisieren()
        with self.c._sperre:
            kp = self.c._kp
        if kp is None:
            raise BwFehler(tr("Tresor ist gesperrt"))
        with open(self.c.datei, "rb") as f:
            vorher = f.read()
        return kp, vorher

    def _speichern(self, kp) -> str:
        import io
        puffer = io.BytesIO()
        kp.save(puffer, transformed_key=kp.transformed_key)
        if self.c._dateistand() != self.c._stand:
            raise BwFehler(tr("KeePass-Datei wurde gerade woanders geändert – nichts gespeichert"))
        daten = puffer.getvalue()
        _atomar_schreiben(self.c.datei, daten)
        stand = self.c._dateistand()
        with self.c._sperre:
            if self.c._kp is kp:
                self.c._stand = stand
        return _hash(daten)

    def _neu_laden(self):
        """Nach einem Fehler: ungespeicherte Änderungen im Speicher verwerfen, Datei neu lesen."""
        with self.c._sperre:
            self.c._stand = None
        try:
            self.c.synchronisieren()
        except Exception:  # noqa: BLE001
            pass

    def _eintrag(self, kp, item_id: str):
        import uuid
        try:
            e = kp.find_entries(uuid=uuid.UUID(item_id), first=True)
        except ValueError:
            e = None
        if e is None:
            raise BwFehler(tr("Eintrag nicht gefunden"))
        return e

    def _ausfuehren(self, arbeit) -> Aktion:
        kp, vorher = self._vorbereiten()
        try:
            a = arbeit(kp)
            nachher = self._speichern(kp)
        except BaseException:
            self._neu_laden()
            raise
        a.datei_vorher, a.datei_nachher = vorher, nachher
        return self._merken(a)

    @staticmethod
    def _url_setzen(e, uris: list[str]):
        vorhanden = [e.url] if e.url else []
        vorhanden += [v for k, v in (e.custom_properties or {}).items() if k.startswith("KP2A_URL")]
        n = sum(1 for k in (e.custom_properties or {}) if k.startswith("KP2A_URL"))
        for u in uris:
            if not u or u in vorhanden:
                continue
            if not e.url:
                e.url = u
            else:
                n += 1
                e.set_custom_property("KP2A_URL" if n == 1 else f"KP2A_URL_{n - 1}", u)
            vorhanden.append(u)

    # --------------------------------------------------------------- Aktionen
    def uebernehmen(self, u: Uebernahme) -> Aktion:
        def arbeit(kp):
            # Übersetzer: Name eines neuen Tresor-Eintrags ohne Namen, Adresse und Benutzer
            name = u.name or (u.uris[0] if u.uris else u.benutzer) or tr("Übernommen")
            e = kp.add_entry(kp.root_group, name, u.benutzer or "", u.passwort or "",
                             notes=u.notizen or None, otp=u.totp or None, force_creation=True)
            self._url_setzen(e, u.uris)
            return Aktion("neu", tr("„{name}“ angelegt").format(name=name), neu_id=str(e.uuid))
        try:
            return self._ausfuehren(arbeit)
        finally:
            u.leeren()

    def passwort_ersetzen(self, item_id: str, neues_pw: str, zusatz_uris: list[str] | None = None,
                          erwartet_sha1: str | None = None) -> Aktion:
        def arbeit(kp):
            e = self._eintrag(kp, item_id)
            _erwartet_pruefen(e.password, erwartet_sha1)
            if e.password == neues_pw:
                raise BwFehler(tr("Passwort ist schon gleich"))
            e.save_history()
            e.password = neues_pw
            e.touch(modify=True)
            self._url_setzen(e, zusatz_uris or [])
            return Aktion("ersetzt", tr("Passwort von „{name}“ ersetzt").format(name=e.title))
        return self._ausfuehren(arbeit)

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str]) -> Aktion:
        if not weg_ids or behalten_id in weg_ids:
            raise BwFehler(tr("Nichts zusammenzuführen"))

        def arbeit(kp):
            from pykeepass.exceptions import UnableToSendToRecycleBin
            haupt = self._eintrag(kp, behalten_id)
            andere = [self._eintrag(kp, i) for i in weg_ids]
            for a in andere:
                if a.attachments or any(k.startswith("KPEX_PASSKEY") for k in a.custom_properties or {}):
                    raise BwFehler(tr("„{name}“ hat einen Passkey oder Anhang – bitte von Hand zusammenführen").format(
                        name=a.title))
            an = kp.tree.find("Meta/RecycleBinEnabled")
            if an is not None and (an.text or "").strip().lower() == "false":
                raise BwFehler(tr("KeePass-Papierkorb ist ausgeschaltet – bitte von Hand zusammenführen"))
            eigene = haupt.custom_properties or {}
            gesehen = {haupt.password} | {v for k, v in eigene.items() if k.startswith(FELD_DUBLETTE)}
            n = sum(1 for k in eigene if k.startswith(FELD_DUBLETTE))
            haupt.save_history()
            for a in andere:
                fremd = a.custom_properties or {}
                self._url_setzen(haupt, ([a.url] if a.url else []) +
                                 [v for k, v in fremd.items() if k.startswith("KP2A_URL")])
                if not haupt.otp and a.otp:
                    haupt.otp = a.otp
                if a.notes and a.notes not in (haupt.notes or ""):
                    haupt.notes = "\n\n".join(x for x in (haupt.notes, a.notes) if x)
                if a.password and a.password not in gesehen:
                    gesehen.add(a.password)
                    n += 1
                    haupt.set_custom_property(FELD_DUBLETTE if n == 1 else f"{FELD_DUBLETTE} {n}", a.password,
                                              protect=True)
                for k, v in fremd.items():
                    if not k.startswith(("KP2A_URL", FELD_DUBLETTE)) and k not in (haupt.custom_properties or {}):
                        haupt.set_custom_property(k, v, protect=a.is_custom_property_protected(k))
                try:
                    kp.trash_entry(a)
                except UnableToSendToRecycleBin as e:
                    raise BwFehler(tr("KeePass-Papierkorb ist ausgeschaltet – bitte von Hand zusammenführen")) from e
            haupt.touch(modify=True)
            n = len(andere)
            return Aktion("zusammengefuehrt", ntr("„{name}“ mit {n} Dublette zusammengeführt",
                                                  "„{name}“ mit {n} Dublette(n) zusammengeführt",
                                                  n).format(name=haupt.title, n=n),
                          geloescht=list(weg_ids))
        return self._ausfuehren(arbeit)

    def _zuruecknehmen(self, a: Aktion) -> None:
        vorher = a.datei_vorher           # einmal lesen: leeren() im Hauptfaden kann es jederzeit leeren
        if not vorher:
            raise BwFehler(tr("Nichts mehr rückgängig zu machen (gesperrt)"))
        with open(self.c.datei, "rb") as f:
            jetzt = _hash(f.read())
        if jetzt != a.datei_nachher:
            raise BwFehler(tr("KeePass-Datei wurde inzwischen geändert – Rückgängig nicht mehr möglich"))
        _atomar_schreiben(self.c.datei, vorher)
        try:
            self.c.synchronisieren()      # neu einlesen (gleicher Schlüssel)
        except Exception:  # noqa: BLE001 – Datei ist zurückgeschrieben; beim nächsten Lesen erneut
            with self.c._sperre:
                self.c._stand = None
