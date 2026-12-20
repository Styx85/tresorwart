"""Nebenspeicher bereinigen – was sicher im Haupttresor steht, dort löschen
oder (KeePass) in eine Gruppe verschieben.

Sicherheitsregeln:
- Unmittelbar vor dem Ändern wird die Quelle neu gelesen und neu mit dem Haupttresor verglichen.
  Angefasst wird nur, was dann noch „gleich wie im Tresor“ ist (auf Wunsch auch „veraltet“:
  Tresor hat für denselben Zugang ein jüngeres Passwort) – nie etwas, das im Tresor fehlt oder
  dort älter ist.
- Browser nur, wenn sie geschlossen sind (sonst überschreiben sie die Datei wieder).
- Vorher eine Sicherung: verschlüsselte Dateien (Firefox logins.json, KeePass, Schlüsselbund)
  zusätzlich als Datei unter ~/.local/share/tresorwart/sicherungen (nur für den Benutzer lesbar);
  Chromium nur im Arbeitsspeicher, weil dessen Passwörter oft nur schwach verschlüsselt sind.
- Rückgängig (bis zum Sperren) schreibt den gesicherten Stand zurück, aber nur, wenn die Datei
  seitdem nicht anderswo geändert wurde. Bitwarden-Einträge landen im Papierkorb des Kontos.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path

from tresorwart import abgleich, aufraeumen, fremdquellen
from tresorwart.einstellungen import STANDARD_GRUPPE, UMGANG_LOESCHEN, UMGANG_MARKIEREN
from tresorwart.fremdquellen import QuelleFehler
from tresorwart.i18n import ntr, tr
from tresorwart.modell import sha1_hex as _sha1


@dataclass
class Bereinigt:
    quelle: str
    anzahl: int
    text: str
    sicherung: str = ""                          # Pfad der Sicherungsdatei (falls auf Platte)
    refs: list[str] = field(default_factory=list)
    _rueck: object = field(default=None, repr=False)   # Rückgängig-Funktion (hält Sicherung im RAM)
    abgelehnt: set[str] = field(default_factory=set)   # angefragt, aber nach frischem Vergleich nicht erlaubt

    @property
    def rueckgaengig_moeglich(self) -> bool:
        return self._rueck is not None

    def rueckgaengig(self) -> str:
        if self._rueck is None:
            raise QuelleFehler(tr("Nicht mehr rückgängig zu machen"))
        self._rueck()                 # scheitert es, bleibt Rückgängig möglich
        self._rueck = None
        return tr("Rückgängig: {quelle} wiederhergestellt").format(quelle=self.quelle)

    def vergessen(self):
        self._rueck = None


@dataclass
class Freigabe:
    """Ein Zugang, den der Benutzer beim Auflösen ausdrücklich freigegeben hat (siehe aufloesen.py)."""
    anzeige: str
    benutzer: str
    pw_sha1: str | None
    beleg_id: str | None              # dieser Eintrag im Haupttresor muss das Passwort haben; None = darf ohne Beleg weg


# ----------------------------------------------------------------------------- Hilfen
SICHERUNG_TAGE = 30     # danach werden Sicherungen gelöscht – gelöschte Zugänge sollen nicht ewig liegen


def _sicherungsordner() -> Path:
    basis = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    p = basis / "tresorwart" / "sicherungen"
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    return p


def alte_sicherungen_loeschen(tage: int = SICHERUNG_TAGE) -> int:
    """Sicherungen älter als `tage` löschen: Dateien und Ordner (Schlüsselbund) direkt im
    Sicherungsordner, nie über Verknüpfungen."""
    basis = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    p = basis / "tresorwart" / "sicherungen"
    if not p.is_dir() or p.is_symlink():
        return 0
    grenze = time.time() - tage * 86400
    n = 0
    for d in p.iterdir():
        try:
            st = d.lstat()
            if d.is_symlink() or st.st_mtime >= grenze:
                continue
            if d.is_file():
                d.unlink()
                n += 1
            elif d.is_dir():
                shutil.rmtree(d)
                n += 1
        except OSError:
            continue
    return n


def _sicherung_schreiben(name: str, daten: bytes, stempel: str | None = None) -> str:
    alte_sicherungen_loeschen()
    stempel = stempel or time.strftime('%Y%m%d-%H%M%S')
    for nr in range(1, 1000):              # zwei in derselben Sekunde: -2, -3 …, nie überschreiben
        ziel = _sicherungsordner() / (f"{stempel}-{name}" if nr == 1 else f"{stempel}-{nr}-{name}")
        try:
            fd = os.open(ziel, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise FileExistsError(str(ziel))
    with os.fdopen(fd, "wb") as f:
        f.write(daten)
    return str(ziel)


def _hash(daten: bytes) -> str:
    return hashlib.sha256(daten).hexdigest()


def _datei_hash(p) -> str:
    with open(p, "rb") as f:
        return _hash(f.read())


def _schreiben(ziel: str, daten: bytes) -> None:
    from tresorwart.schreiben import _atomar_schreiben
    _atomar_schreiben(ziel, daten)


def _im_behaelter() -> bool:
    """Läuft Tresorwart selbst in Flatpak/Snap/Container? Dann sieht es die PIDs des Browsers nicht."""
    return Path("/.flatpak-info").exists() or bool(os.environ.get("container")) or bool(os.environ.get("SNAP"))


def _sperre_aktiv(link: Path) -> bool:
    """Browser-Sperrdatei (Symlink „Rechner-PID“ bzw. „ip:+PID“): vorhanden = Browser läuft (oder
    wurde nicht sauber beendet). Nur wenn sicher ist, dass die PID auf diesem Rechner im selben
    PID-Raum keinem Prozess mehr gehört, gilt sie als alt – im Zweifel „läuft“."""
    if not os.path.lexists(link):
        return False
    try:
        ziel = os.readlink(link)
    except OSError:
        return True
    if _im_behaelter():
        return True
    if "+" in ziel:                       # Firefox: „ip:+PID“
        rechner, pid = "", ziel.rsplit("+", 1)[1]
    else:                                 # Chromium: „Rechnername-PID“
        rechner, _, pid = ziel.rpartition("-")
    if not pid.isdigit():
        return True
    if rechner and rechner != socket.gethostname():
        return True                       # anderer Rechner (geteiltes /home): nicht beurteilbar
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        # Browser in Flatpak/Snap hat einen eigenen PID-Raum
        return "/.var/app/" in str(link) or "/snap/" in str(link)
    except PermissionError:
        return True
    return True


def _firefox_parentlock_gehalten(profil: Path) -> bool:
    """Firefox hält eine fcntl-Sperre auf .parentlock, solange es läuft – das gilt auch über
    PID-Räume hinweg. Nur abfragen (F_GETLK), nie selbst sperren."""
    import fcntl
    import struct
    pfad = profil / ".parentlock"
    try:
        fd = os.open(pfad, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        anfrage = struct.pack("hhqqi4x", fcntl.F_WRLCK, 0, 0, 0, 0)
        antwort = fcntl.fcntl(fd, fcntl.F_GETLK, anfrage)
        return struct.unpack("hhqqi4x", antwort)[0] != fcntl.F_UNLCK
    except OSError:
        return True
    finally:
        os.close(fd)


def laeuft(q: fremdquellen.Quelle) -> str | None:
    """Grund, warum jetzt nicht bereinigt werden kann (Browser offen), sonst None."""
    if q.art == "firefox" and (_sperre_aktiv(Path(q.pfad) / "lock") or _firefox_parentlock_gehalten(Path(q.pfad))):
        return tr("{quelle} läuft (oder wurde nicht sauber beendet) – bitte Firefox schließen").format(quelle=q.name)
    if q.art == "chromium" and _sperre_aktiv(Path(q.pfad).parent / "SingletonLock"):
        return tr("{quelle} läuft – bitte den Browser schließen").format(quelle=q.name)
    return None


def sync_hinweis(q: fremdquellen.Quelle) -> str | None:
    """Browser-Synchronisierung holt außerhalb gelöschte Einträge eventuell zurück."""
    try:
        if q.art == "firefox":
            prefs = (Path(q.pfad) / "prefs.js").read_text(encoding="utf-8", errors="replace")
            if "services.sync.username" in prefs:
                return (tr("Firefox Sync ist an: gelöschte Zugänge können vom Sync-Server zurückkommen.") + " "
                        + tr("Dann besser in Firefox selbst löschen oder Sync für Passwörter ausschalten."))
        if q.art == "chromium":
            prefs = json.loads((Path(q.pfad) / "Preferences").read_text(encoding="utf-8"))
            if prefs.get("account_info") or (prefs.get("sync") or {}).get("has_setup_completed"):
                return (tr("Browser-Synchronisierung ist an: gelöschte Zugänge können zurückkommen.") + " "
                        + tr("Dann besser im Browser selbst löschen."))
    except (OSError, ValueError, AttributeError):
        pass
    return None


def _ausdrueckliche_refs(fremd, tresor, frei: dict[str, Freigabe]) -> set[str]:
    """Nur, was noch genau der freigegebene Zugang ist – und bei „behalten“ im Haupttresor belegt."""
    pw = {e.id: e.pw_sha1 for e in tresor}
    ok = set()
    for fe in fremd:
        f = frei.get(fe.ref)
        if (f is not None and fe.loeschbar and fe.pw_sha1 and fe.pw_sha1 == f.pw_sha1 and fe.anzeige == f.anzeige
                and fe.benutzer.strip().casefold() == f.benutzer.strip().casefold()
                and (f.beleg_id is None or pw.get(f.beleg_id) == fe.pw_sha1)):
            ok.add(fe.ref)
    return ok


def _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch, ausdruecklich=None, verschieben=False) -> set[str]:
    ok = (_erlaubte_refs(q, fremd, tresor, refs, mit_veralteten, verschieben) if ausdruecklich is None
          else _ausdrueckliche_refs(fremd, tresor, ausdruecklich) & set(refs))
    if abbruch is not None:
        abbruch.abgelehnt = set(refs) - ok
    return ok


def _erlaubte_refs(q, fremd, tresor, refs, mit_veralteten: bool | set[str],
                   verschieben: bool = False) -> set[str]:
    """Neu verglichen: nur, was jetzt noch gleich (bzw. sicher veraltet) ist – nie geschützte
    Einträge (Programm-Zugangsdaten, geteilte Organisations-Einträge) und nie ein Eintrag, der
    selbst im Haupttresor steht. mit_veralteten: True = alle, oder nur diese refs dürfen veraltet sein."""
    erg = abgleich.abgleichen(tresor, fremd)
    nach_ref = {e.ref: e for e in fremd}
    tresor_ids = {e.id for e in tresor}
    ok = set()
    for f in erg.funde:
        for k, ref in f.fundstellen:
            if k != q.schluessel or ref not in refs or (k, ref) in f.geschuetzt or ref in tresor_ids:
                continue
            # beim Verschieben geht nichts verloren
            if not verschieben and not aufraeumen.beiwerk_gesichert(f.beiwerk.get((k, ref), frozenset()), [
                    e for e in tresor if e.id in f.tresor_ids]):
                continue
            if f.kategorie == abgleich.GLEICH:
                fe = nach_ref.get(ref)
                # ohne Benutzer: nur, wenn ein Tresor-Eintrag genau diese Adresse hat
                if fe is not None and not aufraeumen.gleich_darf_weg(
                        fe.host, fe.benutzer, [e for e in tresor if e.id in f.tresor_ids]):
                    continue
                ok.add(ref)
            elif f.kategorie == abgleich.ABWEICHEND and (mit_veralteten is True or (mit_veralteten and ref in mit_veralteten)):
                fe = nach_ref.get(ref)
                if fe is not None and aufraeumen.veraltet_darf_weg(
                        fe.host, fe.benutzer, fe.geaendert, [e for e in tresor if e.id in f.tresor_ids]):
                    ok.add(ref)
    return ok


# ----------------------------------------------------------------------------- je Quelle
def bereinigen(q: fremdquellen.Quelle, refs: list[str], umgang: str, gruppe: str, tresor: list,
               staerke_fn, hauptpasswort: str | None = None, mit_veralteten: bool | set[str] = False,
               abbruch: fremdquellen.Abbruch | None = None, haupt=None,
               ausdruecklich: dict[str, Freigabe] | None = None) -> Bereinigt:
    """ausdruecklich: nur Browser, beim Auflösen – ref → Freigabe statt des Vergleichs.
    haupt: Profil des Haupttresors – ist der Nebenspeicher in Wahrheit derselbe Tresor, wird
    nichts angefasst."""
    abbruch = abbruch or fremdquellen.Abbruch()
    if haupt is not None:
        from tresorwart.lokaler_tresor import ist_selber_speicher
        if ist_selber_speicher(q, haupt):
            raise QuelleFehler(tr("{quelle} ist der Haupttresor selbst – nichts bereinigt").format(quelle=q.name))
    if q.extra.get("profil") and haupt is not None:
        from tresorwart.einstellungen import Profil, gleicher_speicher
        if gleicher_speicher(Profil.laden(q.extra["profil"]), haupt):
            raise QuelleFehler(tr("{quelle} ist derselbe Tresor wie der Haupttresor – nichts bereinigt").format(
                quelle=q.name))
    elif q.extra.get("profil"):
        raise QuelleFehler(tr("Haupttresor unbekannt – nichts bereinigt"))
    if umgang not in (UMGANG_LOESCHEN, UMGANG_MARKIEREN):
        raise QuelleFehler(tr("Unbekannte Aktion – nichts bereinigt"))
    if umgang == UMGANG_MARKIEREN and q.art != "keepass":
        raise QuelleFehler(tr("Markieren geht nur bei KeePass"))
    if ausdruecklich is not None and q.art not in ("firefox", "chromium"):
        raise QuelleFehler(tr("Unbekannte Aktion – nichts bereinigt"))
    grund = laeuft(q)
    if grund:
        raise QuelleFehler(grund)
    b = _je_art(q, refs, umgang, gruppe, tresor, staerke_fn, hauptpasswort, mit_veralteten, abbruch, ausdruecklich)
    b.abgelehnt = getattr(abbruch, "abgelehnt", set())
    return b


def _je_art(q, refs, umgang, gruppe, tresor, staerke_fn, hauptpasswort, mit_veralteten, abbruch, ausdruecklich=None) -> Bereinigt:
    if q.art == "firefox":
        return _firefox(q, refs, tresor, staerke_fn, hauptpasswort, mit_veralteten, abbruch, ausdruecklich)
    if q.art == "chromium":
        return _chromium(q, refs, tresor, staerke_fn, mit_veralteten, abbruch, ausdruecklich)
    if q.art == "schluesselbund":
        return _schluesselbund(q, refs, tresor, staerke_fn, mit_veralteten, abbruch)
    if q.art == "keepass":
        return _keepass(q, refs, umgang, gruppe or STANDARD_GRUPPE, tresor, staerke_fn, hauptpasswort,
                        mit_veralteten, abbruch)
    if q.art == "bitwarden":
        return _bitwarden(q, refs, tresor, staerke_fn, hauptpasswort, mit_veralteten, abbruch)
    raise QuelleFehler(tr("Unbekannte Quelle {art}").format(art=q.art))


def _firefox(q, refs, tresor, staerke_fn, hp, mit_veralteten, abbruch, ausdruecklich=None) -> Bereinigt:
    pfad = os.path.join(q.pfad, "logins.json")
    stand = _datei_hash(pfad)
    fremd = q.lesen(staerke_fn, hp, abbruch)
    ok = _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch, ausdruecklich)
    if not ok:
        return Bereinigt(q.name, 0, tr("Nichts mehr zu bereinigen"))
    abbruch.pruefen()
    if laeuft(q):
        raise QuelleFehler(laeuft(q))
    with open(pfad, "rb") as f:
        vorher = f.read()
    if _hash(vorher) != stand:
        raise QuelleFehler(tr("logins.json hat sich beim Lesen geändert – nichts gelöscht"))
    daten = json.loads(vorher)
    logins = daten.get("logins", [])
    behalten = [lg for lg in logins if (lg.get("guid") or str(lg.get("id") or "")) not in ok]
    geaendert = sorted(r for r in ok if r in {lg.get("guid") or str(lg.get("id") or "") for lg in logins})
    n = len(logins) - len(behalten)
    daten["logins"] = behalten
    stempel = time.strftime('%Y%m%d-%H%M%S')
    sicherung = _sicherung_schreiben(f"firefox-{Path(q.pfad).name}-logins.json", vorher, stempel)
    try:      # ohne den passenden Profilschlüssel ist die Sicherung nach einem Schlüsselwechsel unlesbar
        _sicherung_schreiben(f"firefox-{Path(q.pfad).name}-key4.db",
                             (Path(q.pfad) / "key4.db").read_bytes(), stempel)
    except OSError:
        pass
    neu = json.dumps(daten, separators=(",", ":")).encode()
    _schreiben(pfad, neu)
    nachher = _hash(neu)

    def rueck():
        if laeuft(q):
            raise QuelleFehler(laeuft(q))
        if _datei_hash(pfad) != nachher:
            raise QuelleFehler(tr("logins.json wurde inzwischen geändert – bitte die Sicherung von Hand einspielen"))
        _schreiben(pfad, vorher)
    return Bereinigt(q.name, n, ntr("{n} Zugang aus {quelle} gelöscht", "{n} Zugänge aus {quelle} gelöscht",
                                   n).format(n=n, quelle=q.name), sicherung, geaendert, rueck)


def _chromium(q, refs, tresor, staerke_fn, mit_veralteten, abbruch, ausdruecklich=None) -> Bereinigt:
    fremd = q.lesen(staerke_fn, None, abbruch)
    ok = _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch, ausdruecklich)
    if not ok:
        return Bereinigt(q.name, 0, tr("Nichts mehr zu bereinigen"))
    abbruch.pruefen()
    if laeuft(q):
        raise QuelleFehler(laeuft(q))
    nach_datei: dict[str, list[int]] = {}
    for r in ok:
        name, _, rowid = r.rpartition("#")
        if name in ("Login Data", "Login Data For Account") and rowid.isdigit():
            nach_datei.setdefault(name, []).append(int(rowid))
    sicherungen, n, geaendert = {}, 0, []
    erwartet = {fe.ref: fe.pw_sha1 for fe in fremd}
    gesperrt_text = tr("{quelle}: Datenbank ist in Benutzung – bitte den Browser ganz schließen").format(quelle=q.name)

    def checkpoint(con):
        busy = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy and busy[0]:
            raise QuelleFehler(gesperrt_text)

    # Browser-Schlüssel vor jeder Schreibsperre holen (die Abfrage kann eine Entsperr-Abfrage zeigen)
    v11 = fremdquellen._chromium_v11_passwort(q.app, abbruch.cancellable)

    def schluessel_fuer(con) -> dict:
        s = {b"v10": fremdquellen._chromium_schluessel(b"peanuts")}
        if any(bytes(r[0] or b"")[:3] == b"v11" for r in con.execute("SELECT password_value FROM logins")):
            if v11 is not None:
                s[b"v11"] = fremdquellen._chromium_schluessel(v11)
        return s

    try:
        for name, rowids in nach_datei.items():
            pfad = os.path.join(q.pfad, name)
            # wie beim Schreiben in den Browser als Haupttresor: sofortige Schreibsperre, kein Warten
            con = sqlite3.connect(pfad, timeout=0, isolation_level=None)
            try:
                try:
                    checkpoint(con)                                  # alles in die Hauptdatei
                    con.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError as e:
                    raise QuelleFehler(gesperrt_text) from e
                try:
                    if os.path.exists(pfad + "-wal") and os.path.getsize(pfad + "-wal") > 0:
                        raise QuelleFehler(gesperrt_text)
                    with open(pfad, "rb") as f:
                        alt_bytes = f.read()
                    # unter der Sperre neu prüfen: nur Zeilen, deren Passwort noch dasselbe ist wie beim Abgleich
                    schl = schluessel_fuer(con)
                    platz = ",".join("?" * len(rowids))
                    noch_gleich = []
                    for rowid, wert in con.execute(
                            f"SELECT rowid, password_value FROM logins WHERE rowid IN ({platz})", rowids):  # noqa: S608
                        pw = fremdquellen._chromium_entschluesseln(bytes(wert or b""), schl)
                        if pw is not None and erwartet.get(f"{name}#{rowid}") == _sha1(pw):
                            noch_gleich.append(rowid)
                        pw = None
                    if noch_gleich:
                        platz = ",".join("?" * len(noch_gleich))
                        tabellen = [t for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
                        for t in tabellen:                          # Notizen u. Ä. hängen an parent_id
                            spalten = {c[1] for c in con.execute(f"PRAGMA table_info('{t}')")}  # noqa: S608
                            if t != "logins" and "parent_id" in spalten:
                                con.execute(f"DELETE FROM '{t}' WHERE parent_id IN ({platz})",  # noqa: S608
                                            noch_gleich)
                        weg = con.execute(f"DELETE FROM logins WHERE rowid IN ({platz})",  # noqa: S608
                                          noch_gleich).rowcount
                    else:
                        weg = 0
                    abbruch.pruefen()
                    if laeuft(q):
                        raise QuelleFehler(laeuft(q))
                except BaseException:
                    con.rollback()                                   # Datei bleibt unberührt
                    raise
                con.execute("COMMIT")
                sicherungen[pfad] = alt_bytes
                n += weg
                geaendert += [f"{name}#{r}" for r in sorted(noch_gleich)]
                try:
                    checkpoint(con)
                except QuelleFehler:
                    pass          # gespeichert; Rückgängig prüft später, ob noch etwas im WAL liegt
            finally:
                con.close()
    except Exception as e:
        # eine frühere Datei ist schon geändert: nur zurückschreiben, wenn der Browser sicher zu ist
        nicht_zurueck = []
        for pfad, alt in sicherungen.items():
            try:
                if laeuft(q) or any(os.path.exists(pfad + z) and os.path.getsize(pfad + z) > 0
                                    for z in ("-wal", "-journal")):
                    raise OSError("in Benutzung")
                _schreiben(pfad, alt)
            except Exception:  # noqa: BLE001 – jede Datei einzeln; was nicht geht, wird gemeldet
                nicht_zurueck.append(os.path.basename(pfad))
        if nicht_zurueck:
            raise QuelleFehler(tr("{quelle}: abgebrochen ({grund}). In „{dateien}“ wurde schon gelöscht und "
                                  "ließ sich nicht zurückschreiben (Browser offen oder Datei in Benutzung) – "
                                  "bitte prüfen.").format(
                quelle=q.name, grund=e, dateien=", ".join(nicht_zurueck))) from e
        if isinstance(e, QuelleFehler):
            raise
        raise QuelleFehler(tr("{quelle}: Datenbank nicht änderbar ({fehlerart})").format(
            quelle=q.name, fehlerart=e.__class__.__name__)) from e
    nachher = {p: _datei_hash(p) for p in sicherungen}

    def rueck():
        if laeuft(q):
            raise QuelleFehler(laeuft(q))
        if any(_datei_hash(p) != h for p, h in nachher.items()) or any(
                os.path.exists(p + z) and os.path.getsize(p + z) > 0 for p in nachher for z in ("-wal", "-journal")):
            raise QuelleFehler(tr("Datenbank wurde inzwischen geändert – Rückgängig nicht mehr möglich"))
        for p, alt in sicherungen.items():
            for zusatz in ("-wal", "-shm", "-journal"):
                if os.path.exists(p + zusatz):
                    os.unlink(p + zusatz)
            _schreiben(p, alt)
    return Bereinigt(q.name, n, ntr("{n} Zugang aus {quelle} gelöscht", "{n} Zugänge aus {quelle} gelöscht",
                                   n).format(n=n, quelle=q.name), "", geaendert, rueck)


def _schluesselbund(q, refs, tresor, staerke_fn, mit_veralteten, abbruch) -> Bereinigt:
    fremd = q.lesen(staerke_fn, None, abbruch)
    ok = _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch)
    if not ok:
        return Bereinigt(q.name, 0, tr("Nichts mehr zu bereinigen"))
    import gi
    gi.require_version("Secret", "1")
    from gi.repository import Secret
    _nur_gnome_keyring()
    # Sicherung der (verschlüsselten) Schlüsselbund-Dateien – ohne Sicherung kein Löschen
    basis = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "keyrings"
    sicherung = ""
    if not basis.is_dir() or not list(basis.glob("*.keyring")):
        raise QuelleFehler(tr("Schlüsselbund-Dateien nicht gefunden – ohne Sicherung wird nichts gelöscht"))
    if basis.is_dir():
        ziel = _sicherungsordner() / f"{time.strftime('%Y%m%d-%H%M%S')}-schluesselbund"
        ziel.mkdir(mode=0o700)
        for d in basis.glob("*.keyring"):
            shutil.copy2(d, ziel / d.name)
            os.chmod(ziel / d.name, 0o600)
        sicherung = str(ziel)
    c = abbruch.cancellable
    dienst = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS, c)
    n, geaendert = 0, []
    for sammlung in dienst.get_collections() or []:
        if sammlung.get_locked():
            continue
        sammlung.load_items_sync(c)
        for item in sammlung.get_items() or []:
            pfad = item.get_object_path()
            schema = dict(item.get_attributes() or {}).get("xdg:schema", "")
            if pfad in ok and schema in fremdquellen.SCHLUESSELBUND_LOESCHBAR:
                abbruch.pruefen()
                item.delete_sync(c)
                n += 1
                geaendert.append(pfad)
    return Bereinigt(q.name, n, ntr("{n} Eintrag aus dem Schlüsselbund gelöscht", "{n} Einträge aus dem Schlüsselbund gelöscht",
                                   n).format(n=n), sicherung, geaendert)


def _nur_gnome_keyring() -> None:
    """Löschen nur, wenn der Secret Service wirklich gnome-keyring ist – bei KeePassXC oder KWallet
    landen die Löschungen in deren Datenbank (womöglich dem Haupttresor)."""
    from gi.repository import Gio, GLib
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        pid = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                            "GetConnectionUnixProcessID", GLib.Variant("(s)", ("org.freedesktop.secrets",)),
                            GLib.VariantType("(u)"), Gio.DBusCallFlags.NONE, 5000, None).unpack()[0]
        with open(f"/proc/{pid}/comm") as f:
            name = f.read().strip()
    except Exception as e:  # noqa: BLE001
        raise QuelleFehler(tr("Schlüsselbund-Dienst nicht prüfbar – nichts gelöscht")) from e
    if not name.startswith("gnome-keyring"):
        raise QuelleFehler(tr("Schlüsselbund wird von „{dienst}“ bereitgestellt, nicht von gnome-keyring – "
                              "bitte dort selbst aufräumen").format(dienst=name))


def _keepass(q, refs, umgang, gruppe, tresor, staerke_fn, hp, mit_veralteten, abbruch=None) -> Bereinigt:
    import uuid

    from pykeepass.exceptions import UnableToSendToRecycleBin

    from tresorwart.schreiben import _schreibfaehig
    _schreibfaehig()
    c = fremdquellen._konto_oeffnen(q, hp, abbruch)
    try:
        if abbruch is not None:
            abbruch.pruefen()
        kp = c._kp
        vorher_stand = c._stand                     # Stand beim Öffnen, nicht später
        with open(c.datei, "rb") as f:
            vorher = f.read()
        if c._dateistand() != vorher_stand:
            raise QuelleFehler(tr("{quelle}: Datei wurde gerade woanders geändert – nichts geändert").format(quelle=q.name))
        items = c.eintraege()                       # ohne Papierkorb und Vorlagen
        fremd = fremdquellen.items_zu_eintraegen(q, items, staerke_fn)
        ok = _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch, verschieben=umgang == UMGANG_MARKIEREN)
        if not ok:
            return Bereinigt(q.name, 0, tr("Nichts mehr zu bereinigen"))
        if umgang == UMGANG_MARKIEREN:
            g = kp.find_groups(name=gruppe, group=kp.root_group, recursive=False, first=True) \
                or kp.add_group(kp.root_group, gruppe)
        n = schon = 0
        geaendert = []
        for r in sorted(ok):
            e = kp.find_entries(uuid=uuid.UUID(r), first=True)
            if e is None:
                continue
            if umgang == UMGANG_MARKIEREN:
                if e.group == g:
                    schon += 1
                    continue
                kp.move_entry(e, g)
            else:
                try:
                    kp.trash_entry(e)
                except UnableToSendToRecycleBin as ex:
                    raise QuelleFehler(tr("{quelle}: Papierkorb ist ausgeschaltet – nichts gelöscht").format(
                        quelle=q.name)) from ex
            n += 1
            geaendert.append(r)
        if not n:
            return Bereinigt(q.name, 0, tr("Alle schon in „{gruppe}“").format(gruppe=gruppe))
        import io
        puffer = io.BytesIO()
        kp.save(puffer, transformed_key=kp.transformed_key)
        if c._dateistand() != vorher_stand:
            raise QuelleFehler(tr("{quelle}: Datei wurde gerade woanders geändert – nichts gespeichert").format(quelle=q.name))
        neu = puffer.getvalue()
        if abbruch is not None:
            abbruch.pruefen()                      # inzwischen gesperrt: nichts mehr schreiben
        if not c.entsperrt:
            raise QuelleFehler(tr("{quelle}: gesperrt – nichts gespeichert").format(quelle=q.name))
        sicherung = _sicherung_schreiben(f"keepass-{Path(c.datei).name}", vorher)
        _schreiben(c.datei, neu)
        nachher = _hash(neu)
        pfad = c.datei
    finally:
        c.beenden()

    def rueck():
        if _datei_hash(pfad) != nachher:
            raise QuelleFehler(tr("KeePass-Datei wurde inzwischen geändert – bitte die Sicherung von Hand einspielen"))
        _schreiben(pfad, vorher)
    if umgang == UMGANG_MARKIEREN:
        text = ntr("{n} Eintrag in „{gruppe}“ verschoben", "{n} Einträge in „{gruppe}“ verschoben",
                   n).format(n=n, gruppe=gruppe)
    else:
        text = ntr("{n} Eintrag aus {quelle} in den Papierkorb", "{n} Einträge aus {quelle} in den Papierkorb",
                   n).format(n=n, quelle=q.name)
    if schon:
        text += " " + ntr("({n} war schon dort)", "({n} waren schon dort)", schon).format(n=schon)
    return Bereinigt(q.name, n, text, sicherung, geaendert, rueck)


def _bitwarden(q, refs, tresor, staerke_fn, hp, mit_veralteten, abbruch=None) -> Bereinigt:
    c = fremdquellen._konto_oeffnen(q, hp, abbruch)
    try:
        items = [i for i in c.eintraege() if i.get("type") == 1]
        fremd = fremdquellen.items_zu_eintraegen(q, items, staerke_fn)
        ok = _freigeben(q, fremd, tresor, refs, mit_veralteten, abbruch)
        n, geaendert, fehler = 0, [], None
        for i in sorted(ok):
            if abbruch is not None and abbruch.abgebrochen:      # gesperrt: sofort aufhören
                fehler = QuelleFehler(tr("abgebrochen (gesperrt)"))
                break
            try:
                c._anfrage("DELETE", f"/object/item/{i}")          # Papierkorb, 30 Tage wiederherstellbar
            except Exception as e:  # noqa: BLE001 – Teilergebnis melden
                fehler = e
                break
            n += 1
            geaendert.append(i)
        if n:
            try:
                c._anfrage("POST", "/sync", zeit=60)
            except Exception:  # noqa: BLE001,S110
                pass
    finally:
        c.beenden()
    if fehler is not None:
        return Bereinigt(q.name, n, ntr("{n} Eintrag in den Papierkorb, dann Fehler ({fehlerart}) – Rest nicht gelöscht",
                                        "{n} Einträge in den Papierkorb, dann Fehler ({fehlerart}) – Rest nicht gelöscht",
                                        n).format(n=n, fehlerart=type(fehler).__name__), "", geaendert)
    return Bereinigt(q.name, n, ntr("{n} Eintrag aus {quelle} in dessen Papierkorb verschoben",
                                    "{n} Einträge aus {quelle} in dessen Papierkorb verschoben",
                                    n).format(n=n, quelle=q.name), "", geaendert)
