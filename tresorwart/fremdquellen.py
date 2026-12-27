"""Passwörter aus anderen Speichern einlesen – nur lesend.

Quellen: Firefox (logins.json über NSS, in einem eigenen Prozess), Chromium-Browser (Chromium,
Chrome, Brave, Vivaldi, Edge; „Login Data“ + Schlüssel aus dem Schlüsselbund) und der
GNOME-Schlüsselbund (Secret Service).

Vom Klartext-Passwort bleiben nur SHA-1 (für Abgleich und HIBP) und die Stärke übrig; der
Klartext wird beim Einlesen sofort verworfen. Die Browserdateien werden vor dem Lesen in ein
privates Verzeichnis unter $XDG_RUNTIME_DIR (Arbeitsspeicher) kopiert und danach gelöscht, damit
der laufende Browser nicht gestört und nichts an seinen Dateien verändert wird.
"""

from __future__ import annotations

import configparser
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import cached_property
from pathlib import Path

from tresorwart import domains
from tresorwart.i18n import ntr, tr
from tresorwart.modell import sha1_hex


class QuelleFehler(Exception):
    """Lesen einer Quelle ist gescheitert (Meldung für die Oberfläche)."""


class HauptpasswortNoetig(QuelleFehler):
    """Firefox ist mit einem Hauptpasswort geschützt (oder es war falsch)."""


@dataclass
class FremdEintrag:
    quelle: str                 # z. B. "Firefox (default-release)"
    uri: str                    # "" wenn unbekannt (manche Schlüsselbund-Einträge)
    benutzer: str
    pw_sha1: str | None
    staerke: int | None
    geaendert: datetime | None
    name: str = ""              # Bezeichnung (Schlüsselbund, KeePass-Titel)
    quelle_id: str = ""         # Quelle.schluessel – zum erneuten Lesen/Bereinigen
    ref: str = ""               # Kennung in der Quelle (Firefox-guid, Chromium-Zeile, Objektpfad, UUID)
    gruppe: str = ""            # KeePass: Gruppe des Eintrags
    # True: das Datum stammt sehr wahrscheinlich von einer Passwortänderung. False: womöglich nur Anlage, Import oder eine
    # andere Bearbeitung – das Passwort kann dann viel älter sein (EN: date may just be the import date)
    datum_belegt: bool = False
    beiwerk: frozenset[str] = frozenset()   # Notiz, Einmalcode, Felder … (modell.merkmale); UNLESBAR = unbekannt
    loeschbar: bool = True      # False: darf beim Bereinigen nie gelöscht werden (Programm-Zugangsdaten)

    @cached_property
    def host(self) -> str | None:
        return domains.host_aus_uri(self.uri) if self.uri else None

    @cached_property
    def domain(self) -> str | None:
        return domains.registrierbare_domain(self.host) if self.host else None

    @property
    def anzeige(self) -> str:
        return self.host or self.name or self.uri or tr("(ohne Adresse)")   # gleich PLATZHALTER_OHNE_ADRESSE


# Platzhalter ohne Adresse; in Schlüsseln (Ignorieren) immer dieser deutsche Text, damit ein
# Sprachwechsel ignorierte Fälle nicht zurückbringt (übersetzt wird er in FremdEintrag.anzeige).
PLATZHALTER_OHNE_ADRESSE = "(ohne Adresse)"


def _eintrag(quelle, uri, benutzer, pw, geaendert, staerke_fn, name="", quelle_id="", ref="") -> FremdEintrag:
    """Baut den Eintrag; das Passwort wird nur hier angefasst und nicht gespeichert."""
    hat = bool(pw)
    hinweise = [h for h in (benutzer, name, domains.host_aus_uri(uri) if uri else "") if h]
    return FremdEintrag(quelle=quelle, uri=uri or "", benutzer=benutzer or "",
                        pw_sha1=sha1_hex(pw) if hat else None,
                        staerke=staerke_fn(pw, hinweise) if hat else None,
                        geaendert=geaendert, name=name or "", quelle_id=quelle_id, ref=ref)


@dataclass
class Klartext:
    """Ein Zugang im Klartext – nur kurz für das Übernehmen gehalten, danach leeren()."""
    benutzer: str
    passwort: str = field(repr=False)
    uris: list[str] = field(default_factory=list)
    name: str = ""
    notizen: str | None = field(default=None, repr=False)
    totp: str | None = field(default=None, repr=False)
    notiz_unlesbar: bool = False            # es gibt dort eine Notiz, die sich nicht entschlüsseln lässt

    def leeren(self):
        self.passwort = ""
        self.notizen = None
        self.totp = None


class Abbruch:
    """Bricht einen laufenden Lesevorgang ab (beim Sperren): stoppt vor der nächsten Quelle,
    bricht Schlüsselbund-Abfragen ab und beendet den Firefox-Leseprozess."""

    def __init__(self):
        self._ereignis = threading.Event()
        self._sperre = threading.Lock()
        self._prozess = None
        self._bei_abbruch: list = []
        self.bei_schritt = None           # Fortschritt: bei_schritt(Nummer), läuft im Arbeitsfaden
        self._schritte = 0
        try:
            from gi.repository import Gio
            self.cancellable = Gio.Cancellable()
        except ImportError:
            self.cancellable = None

    @property
    def abgebrochen(self) -> bool:
        return self._ereignis.is_set()

    def pruefen(self):
        if self.abgebrochen:
            raise QuelleFehler(tr("abgebrochen"))

    def schritt(self):
        """Vor jedem Teil einer Sammelaktion: abbrechbar, und der Fortschritt zählt weiter."""
        self.pruefen()
        self._schritte += 1
        if self.bei_schritt is not None:
            self.bei_schritt(self._schritte)

    def prozess_setzen(self, p):
        with self._sperre:
            self._prozess = p
            if p is not None and self.abgebrochen:
                p.kill()

    def beim_abbruch(self, fn) -> None:
        """fn beim Abbrechen aufrufen (z. B. einen geöffneten Nebentresor sperren) – sofort, wenn
        schon abgebrochen."""
        with self._sperre:
            if not self.abgebrochen:
                self._bei_abbruch.append(fn)
                return
        fn()

    def abbrechen(self):
        self._ereignis.set()
        if self.cancellable is not None:
            self.cancellable.cancel()
        with self._sperre:
            if self._prozess is not None:
                self._prozess.kill()
            aufrufe, self._bei_abbruch = self._bei_abbruch, []
        for fn in aufrufe:
            try:
                fn()
            except Exception:  # noqa: BLE001,S110 – Sperren beim Abbruch darf nie scheitern
                pass


PRAEFIX = "tresorwart-"


def _laufzeit_verzeichnis() -> str:
    basis = os.environ.get("XDG_RUNTIME_DIR")
    if not basis or not os.path.isdir(basis):
        # /tmp kann auf der Platte liegen – dann lieber gar nicht lesen
        raise QuelleFehler(tr("Kein privates Laufzeitverzeichnis ($XDG_RUNTIME_DIR)"))
    return basis


def _privates_verzeichnis() -> str:
    return tempfile.mkdtemp(prefix=PRAEFIX, dir=_laufzeit_verzeichnis())


def reste_entfernen(aelter_als_s: float = 600) -> None:
    """Liegengebliebene Kopien (Absturz, Abbruch) aus früheren Läufen löschen."""
    try:
        basis = _laufzeit_verzeichnis()
    except QuelleFehler:
        return
    grenze = time.time() - aelter_als_s
    for name in os.listdir(basis):
        pfad = os.path.join(basis, name)
        try:
            if name.startswith(PRAEFIX) and os.path.isdir(pfad) and not os.path.islink(pfad) \
                    and os.stat(pfad).st_uid == os.getuid() and os.stat(pfad).st_mtime < grenze:
                shutil.rmtree(pfad, ignore_errors=True)
        except OSError:
            pass


@dataclass
class Quelle:
    art: str                    # "firefox" | "chromium" | "schluesselbund"
    name: str                   # Anzeige
    pfad: str = ""              # Profilordner
    app: str = ""               # Chromium: Name im Schlüsselbund ("chromium", "chrome" …)
    extra: dict = field(default_factory=dict)

    @property
    def schluessel(self) -> str:
        if self.art == "keepass" and self.extra.get("profil"):
            return f"keepass:{self.extra['profil']}"     # bleibt gleich, wenn die Datei umzieht
        if self.art == "schluesselbund":
            return SCHLUESSELBUND_ID                     # unabhängig vom (übersetzten) Anzeigenamen
        return f"{self.art}:{self.pfad or self.name}"

    def lesen(self, staerke_fn, hauptpasswort: str | None = None,
              abbruch: Abbruch | None = None) -> list[FremdEintrag]:
        abbruch = abbruch or Abbruch()
        abbruch.pruefen()
        self.extra.pop("hinweis", None)
        if self.art == "firefox":
            return firefox_lesen(self, hauptpasswort, abbruch)
        if self.art == "chromium":
            return chromium_lesen(self, staerke_fn, abbruch=abbruch)
        if self.art == "schluesselbund":
            return schluesselbund_lesen(staerke_fn, abbruch)
        if self.art == "keepass":
            return keepass_lesen(self, staerke_fn, hauptpasswort, abbruch)
        if self.art == "bitwarden":
            return bitwarden_lesen(self, staerke_fn, hauptpasswort, abbruch)
        raise QuelleFehler(tr("Unbekannte Quelle {art}").format(art=self.art))

    def klartext(self, ref: str, hauptpasswort: str | None = None, abbruch: Abbruch | None = None,
                 pw_sha1: str | None = None, stapel: Stapel | None = None) -> Klartext:
        """Einen Zugang frisch im Klartext lesen (zum Übernehmen in den Haupttresor). Mit pw_sha1
        wird geprüft, dass es noch dasselbe Passwort ist wie beim Abgleich. stapel: siehe Stapel."""
        abbruch = abbruch or Abbruch()
        abbruch.pruefen()
        try:
            k = self._klartext(ref, hauptpasswort, abbruch, stapel)
        except HauptpasswortNoetig as e:
            e.quelle = self.schluessel
            raise
        if pw_sha1 and sha1_hex(k.passwort) != pw_sha1:
            k.leeren()
            raise QuelleFehler(tr("{quelle}: Zugang hat sich seit dem Abgleich geändert – bitte neu einlesen").format(
                quelle=self.name))
        return k

    def _klartext(self, ref, hauptpasswort, abbruch, stapel=None) -> Klartext:
        if self.art == "firefox":
            k = firefox_klartext(self, ref, hauptpasswort, abbruch)
        elif self.art == "chromium":
            k = chromium_klartext(self, ref, abbruch)
        elif self.art == "schluesselbund":
            k = schluesselbund_klartext(ref, abbruch)
        elif self.art in ("keepass", "bitwarden"):
            k = konto_klartext(self, ref, hauptpasswort, abbruch, stapel)
        else:
            raise QuelleFehler(tr("Unbekannte Quelle {art}").format(art=self.art))
        return k


# ----------------------------------------------------------------------------- finden
def _heim() -> Path:
    return Path(os.path.expanduser("~"))


FIREFOX_ORTE = (".mozilla/firefox", ".config/mozilla/firefox",
                ".var/app/org.mozilla.firefox/.mozilla/firefox",
                ".var/app/org.mozilla.firefox/config/mozilla/firefox",
                "snap/firefox/common/.mozilla/firefox",
                ".librewolf", ".var/app/io.gitlab.librewolf-community/.librewolf")

# (Anzeige, Ordner unter dem Heimverzeichnis, Name im Schlüsselbund)
CHROMIUM_ORTE = (
    ("Chromium", ".config/chromium", "chromium"),
    ("Chromium", ".var/app/org.chromium.Chromium/config/chromium", "chromium"),
    ("Google Chrome", ".config/google-chrome", "chrome"),
    ("Google Chrome", ".var/app/com.google.Chrome/config/google-chrome", "chrome"),
    ("Brave", ".config/BraveSoftware/Brave-Browser", "brave"),
    ("Brave", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser", "brave"),
    ("Vivaldi", ".config/vivaldi", "chrome"),
    ("Vivaldi", ".var/app/com.vivaldi.Vivaldi/config/vivaldi", "chrome"),
    ("Microsoft Edge", ".config/microsoft-edge", "chromium"),
    ("Microsoft Edge", ".var/app/com.microsoft.Edge/config/microsoft-edge", "chromium"),
)


def _firefox_profile(basis: Path) -> list[tuple[str, Path]]:
    ini = basis / "profiles.ini"
    profile: list[tuple[str, Path]] = []
    if ini.is_file():
        cp = configparser.RawConfigParser()
        try:
            cp.read(ini, encoding="utf-8")
        except (configparser.Error, OSError):
            cp = None
        for abschnitt in (cp.sections() if cp else []):
            if not abschnitt.startswith("Profile") or not cp.has_option(abschnitt, "Path"):
                continue
            p = cp.get(abschnitt, "Path")
            relativ = cp.get(abschnitt, "IsRelative", fallback="1") == "1"
            pfad = (basis / p) if relativ else Path(p)
            profile.append((cp.get(abschnitt, "Name", fallback=pfad.name), pfad))
    else:
        profile = [(p.name, p) for p in basis.iterdir() if p.is_dir()] if basis.is_dir() else []
    return [(n, p) for n, p in profile if (p / "logins.json").is_file()]


def _chromium_profilname(basis: Path, ordner: str) -> str:
    try:
        cache = json.loads((basis / "Local State").read_text(encoding="utf-8"))["profile"]["info_cache"]
        return cache.get(ordner, {}).get("name") or ordner
    except (OSError, ValueError, KeyError, TypeError):
        return ordner


def finden(heim: Path | None = None) -> list[Quelle]:
    """Alle Quellen mit gespeicherten Passwörtern (ohne sie zu öffnen)."""
    heim = heim or _heim()
    quellen: list[Quelle] = []
    gesehen: set[str] = set()
    for ort in FIREFOX_ORTE:
        basis = heim / ort
        browser = "LibreWolf" if "librewolf" in ort else "Firefox"
        for name, pfad in _firefox_profile(basis) if basis.is_dir() else []:
            echt = str(pfad.resolve())
            if echt not in gesehen:
                gesehen.add(echt)
                quellen.append(Quelle("firefox", f"{browser} ({name})", str(pfad)))
    for browser, ort, app in CHROMIUM_ORTE:
        basis = heim / ort
        if not basis.is_dir():
            continue
        for p in sorted(basis.iterdir()):
            if p.is_dir() and (p / "Login Data").is_file():
                echt = str(p.resolve())
                if echt not in gesehen:
                    gesehen.add(echt)
                    quellen.append(Quelle("chromium", f"{browser} ({_chromium_profilname(basis, p.name)})",
                                          str(p), app=app))
    quellen.append(Quelle("schluesselbund", tr("GNOME-Schlüsselbund")))
    return quellen


def konten_quellen(ausser: str = "") -> list[Quelle]:
    """Andere eingerichtete Konten (KeePass-Dateien, Bitwarden/Vaultwarden) als Nebenspeicher –
    außer dem gerade offenen Konto."""
    from tresorwart.einstellungen import ART_BITWARDEN, ART_KEEPASS, Profil, alle_profile, gleicher_speicher
    offen = Profil.laden(ausser) if ausser else None
    out = []
    for p in alle_profile():
        if p.name == ausser or (offen is not None and gleicher_speicher(p, offen)):
            continue
        if p.art == ART_KEEPASS and p.datei:
            out.append(Quelle("keepass", f"KeePass ({p.titel})", os.path.expanduser(p.datei),
                              extra={"schluesseldatei": p.schluesseldatei, "profil": p.name}))
        elif p.art == ART_BITWARDEN and p.gespeichert():
            out.append(Quelle("bitwarden", p.titel, "", extra={"profil": p.name}))
    return out


def _konto_client(quelle: Quelle):
    from tresorwart.einstellungen import Profil
    from tresorwart.keepass import KeePassClient
    if quelle.art == "keepass":
        return KeePassClient(quelle.pfad, quelle.extra.get("schluesseldatei") or None)
    from tresorwart.bwclient import BwClient
    p = Profil.laden(quelle.extra["profil"])
    return BwClient(p.bw_verzeichnis, ca_datei=p.ca_datei or None)


def _konto_oeffnen(quelle: Quelle, hauptpasswort: str | None, abbruch: Abbruch | None = None):
    """Konto-Nebenspeicher entsperren; Aufrufer muss den Client wieder beenden. Mit abbruch wird
    der Client beim Sperren von Tresorwart sofort mit beendet."""
    from tresorwart.bwclient import BwFehler
    schl = quelle.extra.get("schluesseldatei") or None if quelle.art == "keepass" else None
    if not hauptpasswort and not schl:
        raise HauptpasswortNoetig(tr("Hauptpasswort für {quelle} nötig").format(quelle=quelle.name))
    c = _konto_client(quelle)
    if abbruch is not None:
        abbruch.beim_abbruch(c.beenden)
    try:
        if quelle.art == "bitwarden":
            st = c.status().get("status")
            if st in (None, "unauthenticated"):
                raise QuelleFehler(tr("{quelle}: nicht angemeldet – erst in Tresorwart öffnen").format(quelle=quelle.name))
        c.entsperren(hauptpasswort or "")
        if quelle.art == "bitwarden":
            c.synchronisieren()
    except BwFehler as e:
        c.beenden()
        from tresorwart.bwclient import FalschesPasswort, falsches_passwort
        if isinstance(e, FalschesPasswort) or falsches_passwort(str(e)):
            if not hauptpasswort and schl:
                raise QuelleFehler(tr("{quelle}: Schlüsseldatei falsch (oder Hauptpasswort nötig)").format(
                    quelle=quelle.name)) from e
            raise HauptpasswortNoetig((tr("Hauptpasswort für {quelle} falsch") if hauptpasswort
                                       else tr("Hauptpasswort für {quelle} nötig")).format(quelle=quelle.name)) from e
        raise QuelleFehler(f"{quelle.name}: {e}") from e
    except BaseException:
        c.beenden()
        raise
    return c


def bitwarden_lesen(quelle: Quelle, staerke_fn, hauptpasswort: str | None,
                    abbruch: Abbruch | None = None) -> list[FremdEintrag]:
    return keepass_lesen(quelle, staerke_fn, hauptpasswort, abbruch)


class Stapel:
    """Für mehrere Klartext-Zugriffe hintereinander: jedes Konto (KeePass-Datei, Bitwarden) nur einmal öffnen –
    das Entsperren dauert je Mal Sekunden. Als Kontext benutzen; am Ende wird alles geschlossen und geleert.
    EN: open each account only once for a batch of reads; use as a context manager."""

    def __init__(self):
        self._offen: dict[str, tuple] = {}

    def __enter__(self) -> "Stapel":
        return self

    def konto(self, quelle: Quelle, hauptpasswort: str | None, abbruch: Abbruch | None) -> tuple:
        """(Client, Einträge je ID)"""
        if quelle.schluessel not in self._offen:
            items: dict = {}
            self._offen[quelle.schluessel] = (c := _konto_oeffnen(quelle, hauptpasswort, abbruch), items)
            if abbruch is not None:
                abbruch.pruefen()
            items.update((i.get("id"), i) for i in c.eintraege())
        return self._offen[quelle.schluessel]

    def __exit__(self, *_):
        for c, items in self._offen.values():
            for i in items.values():
                for k in ("password", "totp"):
                    (i.get("login") or {}).pop(k, None)
            items.clear()
            try:
                c.beenden()
            except Exception:  # noqa: BLE001 – die übrigen trotzdem schließen
                pass
        self._offen.clear()


def konto_klartext(quelle: Quelle, ref: str, hauptpasswort: str | None, abbruch: Abbruch | None = None,
                   stapel: Stapel | None = None) -> Klartext:
    if stapel is None:
        with Stapel() as einzeln:
            return konto_klartext(quelle, ref, hauptpasswort, abbruch, einzeln)
    c, items = stapel.konto(quelle, hauptpasswort, abbruch)
    if abbruch is not None:
        abbruch.pruefen()
    item = items.get(ref)
    if item is None:
        raise QuelleFehler(tr("{quelle}: Eintrag nicht mehr da – bitte neu einlesen").format(quelle=quelle.name))
    notizen = item.get("notes")
    if quelle.art == "keepass":       # als_item nennt nur, ob es Notizen gibt
        import uuid
        from tresorwart.keepass import _aufgeloest
        e = c._kp.find_entries(uuid=uuid.UUID(ref), first=True)
        notizen = (_aufgeloest(c._kp, e.notes) or e.notes) if e is not None else None
    login = item.get("login") or {}
    return Klartext(login.get("username") or "", login.get("password") or "",
                    [u["uri"] for u in login.get("uris") or [] if u.get("uri")], item.get("name") or "",
                    notizen or None, login.get("totp") or None)


def keepass_lesen(quelle: Quelle, staerke_fn, hauptpasswort: str | None,
                  abbruch: Abbruch | None = None) -> list[FremdEintrag]:
    """Liest ein Konto (KeePass-Datei oder Bitwarden) als Nebenspeicher."""
    c = _konto_oeffnen(quelle, hauptpasswort, abbruch)
    try:
        if abbruch is not None:
            abbruch.pruefen()
        items = [i for i in c.eintraege() if i.get("type") == 1]
    finally:
        c.beenden()
    return items_zu_eintraegen(quelle, items, staerke_fn)


def items_zu_eintraegen(quelle: Quelle, items: list[dict], staerke_fn) -> list[FremdEintrag]:
    """bw-artige Einträge (Bitwarden, KeePass über als_item) zu Prüfwerten; leert die Liste."""
    from tresorwart.modell import _datum, beiwerk
    out = []
    try:
        for it in items:
            login = it.get("login") or {}
            uris = [u["uri"] for u in login.get("uris") or [] if u.get("uri")]
            out.append(_eintrag(quelle.name, uris[0] if uris else "", login.get("username") or "",
                                login.get("password") or "",
                                _datum(login.get("passwordRevisionDate")) or _datum(it.get("revisionDate")),
                                staerke_fn, name=it.get("name") or "", quelle_id=quelle.schluessel,
                                ref=it.get("id") or ""))
            out[-1].datum_belegt = (_datum(login.get("passwordRevisionDate")) is not None
                                    and login.get("_datum_belegt", True))
            out[-1].beiwerk = beiwerk(it, neben=True)
            out[-1].gruppe = it.get("_gruppe") or ""
            out[-1].loeschbar = not it.get("organizationId")     # geteilte Einträge nie anfassen
    finally:
        for it in items:
            (it.get("login") or {}).pop("password", None)
            (it.get("login") or {}).pop("totp", None)
        items.clear()
    return out


# ----------------------------------------------------------------------------- Firefox
# Meldungen des Leseprozesses (firefox_leser.py läuft mit -I ohne Übersetzungen und meldet
# deutsche Texte); hier für die Oberfläche übersetzt. Unbekanntes (z. B. Ausnahme-Namen) bleibt.
_LESER_FEHLER = {
    "libnss3 fehlt (Paket nss)": tr("libnss3 fehlt (Paket nss)"),
    # Übersetzer: Fehlerursache, „Entschlüsseln ist gescheitert“
    "entschlüsseln": tr("entschlüsseln"),
    # Übersetzer: Fehlerursache, „Verschlüsseln ist gescheitert“
    "verschlüsseln": tr("verschlüsseln"),
    "key4.db fehlt (sehr altes Profil?)": tr("key4.db fehlt (sehr altes Profil?)"),
    "NSS startet nicht": tr("NSS startet nicht"),
    "Gegenprobe fehlgeschlagen": tr("Gegenprobe fehlgeschlagen"),
    "nicht gefunden": tr("nicht gefunden"),
    "keine Anmeldedaten entschlüsselbar": tr("keine Anmeldedaten entschlüsselbar"),
    # Übersetzer: Fehlerursache, ungültige Eingabe an den Leseprozess
    "Eingabe": tr("Eingabe"),
}


def _leser_fehler(text: str | None) -> str | None:
    return _LESER_FEHLER.get(text, text) if text else text


def firefox_lesen(quelle: Quelle, hauptpasswort: str | None, abbruch: Abbruch | None = None) -> list[FremdEintrag]:
    """Liest in einem eigenen Prozess (NSS lässt sich pro Prozess nur einmal sauber öffnen).
    Das Hauptpasswort geht über stdin, zurück kommen nur Hashes und Stärke. Das private
    Kopierverzeichnis legt dieser Prozess an und räumt es auch auf (auch wenn das Kind
    abgebrochen wird)."""
    abbruch = abbruch or Abbruch()
    paket = str(Path(__file__).resolve().parent.parent)
    tmp = _privates_verzeichnis()
    try:
        # -I: kein aktuelles Verzeichnis, keine Umgebungs-Pfade im Prozess mit Klartext
        p = subprocess.Popen([sys.executable, "-I", "-c",
                              "import sys; sys.path.insert(0, sys.argv[1]); "
                              "from tresorwart.firefox_leser import main; sys.exit(main(sys.argv[2:]))",
                              paket, quelle.pfad, tmp],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, cwd=paket)
        abbruch.prozess_setzen(p)
        try:
            ausgabe, _ = p.communicate((hauptpasswort or "") + "\n", timeout=180)
        except subprocess.TimeoutExpired as e:
            p.kill()
            p.wait()
            raise QuelleFehler(tr("Firefox-Profil: Zeitüberschreitung")) from e
        finally:
            abbruch.prozess_setzen(None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    abbruch.pruefen()
    try:
        daten = json.loads(ausgabe or "{}")
    except ValueError:
        daten = {}
    if daten.get("fehler") == "hauptpasswort":
        raise HauptpasswortNoetig(tr("Firefox-Hauptpasswort nötig") if not hauptpasswort
                                  else tr("Firefox-Hauptpasswort falsch"))
    if daten.get("fehler") or p.returncode != 0:
        raise QuelleFehler(tr("Firefox-Profil nicht lesbar: {grund}").format(
            grund=_leser_fehler(daten.get("fehler")) or tr("unbekannter Fehler")))
    out = []
    for e in daten.get("eintraege", []):
        t = e.get("geaendert_ms")
        out.append(FremdEintrag(quelle=quelle.name, uri=e.get("uri") or "", benutzer=e.get("benutzer") or "",
                                pw_sha1=e.get("sha1"), staerke=e.get("staerke"),
                                geaendert=datetime.fromtimestamp(t / 1000, timezone.utc) if t else None,
                                quelle_id=quelle.schluessel, ref=e.get("ref") or "",
                                datum_belegt=bool(e.get("belegt"))))
    if daten.get("unlesbar"):
        n = daten["unlesbar"]
        quelle.extra["hinweis"] = ntr("{n} nicht entschlüsselbar", "{n} nicht entschlüsselbar", n).format(n=n)
    return out


def firefox_klartext(quelle: Quelle, ref: str, hauptpasswort: str | None, abbruch: Abbruch) -> Klartext:
    paket = str(Path(__file__).resolve().parent.parent)
    tmp = _privates_verzeichnis()
    try:
        p = subprocess.Popen([sys.executable, "-I", "-c",
                              "import sys; sys.path.insert(0, sys.argv[1]); "
                              "from tresorwart.firefox_leser import main; sys.exit(main(sys.argv[2:]))",
                              paket, quelle.pfad, tmp, ref],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, cwd=paket)
        abbruch.prozess_setzen(p)
        try:
            ausgabe, _ = p.communicate((hauptpasswort or "") + "\n", timeout=120)
        except subprocess.TimeoutExpired as e:
            p.kill()
            p.wait()
            raise QuelleFehler(tr("Firefox-Profil: Zeitüberschreitung")) from e
        finally:
            abbruch.prozess_setzen(None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    abbruch.pruefen()
    try:
        daten = json.loads(ausgabe or "{}")
    except ValueError:
        daten = {}
    ausgabe = None  # noqa: F841
    if daten.get("fehler") == "hauptpasswort":
        raise HauptpasswortNoetig(tr("Firefox-Hauptpasswort nötig") if not hauptpasswort
                                  else tr("Firefox-Hauptpasswort falsch"))
    if daten.get("fehler") == "nicht gefunden":
        raise QuelleFehler(tr("{quelle}: Zugang nicht mehr da – bitte neu einlesen").format(quelle=quelle.name))
    k = daten.pop("klartext", None)
    if not k:
        raise QuelleFehler(tr("Firefox-Profil nicht lesbar: {grund}").format(
            grund=_leser_fehler(daten.get("fehler")) or tr("unbekannter Fehler")))
    try:
        return Klartext(k.get("benutzer") or "", k.get("passwort") or "", [k["uri"]] if k.get("uri") else [])
    finally:
        k.clear()


def firefox_verschluesseln(quelle: Quelle, hauptpasswort: str | None, texte: list[str],
                           abbruch: Abbruch | None = None) -> list[str]:
    """Texte mit dem Schlüssel des Profils verschlüsseln (eigener Prozess, Klartext nur über die
    Pipe) – für Firefox als Haupttresor."""
    abbruch = abbruch or Abbruch()
    paket = str(Path(__file__).resolve().parent.parent)
    tmp = _privates_verzeichnis()
    eingabe = (hauptpasswort or "") + "\n" + json.dumps(texte) + "\n"
    try:
        p = subprocess.Popen([sys.executable, "-I", "-c",
                              "import sys; sys.path.insert(0, sys.argv[1]); "
                              "from tresorwart.firefox_leser import main; sys.exit(main(sys.argv[2:]))",
                              paket, quelle.pfad, tmp, "--verschluesseln"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, cwd=paket)
        abbruch.prozess_setzen(p)
        try:
            ausgabe, _ = p.communicate(eingabe, timeout=120)
        except subprocess.TimeoutExpired as e:
            p.kill()
            p.wait()
            raise QuelleFehler(tr("Firefox-Profil: Zeitüberschreitung")) from e
        finally:
            abbruch.prozess_setzen(None)
            eingabe = None  # noqa: F841
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    try:
        daten = json.loads(ausgabe or "{}")
    except ValueError:
        daten = {}
    if daten.get("fehler") == "hauptpasswort":
        raise HauptpasswortNoetig(tr("Firefox-Hauptpasswort nötig") if not hauptpasswort
                                  else tr("Firefox-Hauptpasswort falsch"))
    werte = daten.get("werte")
    if not isinstance(werte, list) or len(werte) != len(texte):
        raise QuelleFehler(tr("Firefox: verschlüsseln fehlgeschlagen ({grund})").format(
            grund=_leser_fehler(daten.get("fehler")) or tr("unbekannt")))
    return werte


# ----------------------------------------------------------------------------- Chromium
_GRUND_OHNE_SCHLUESSEL = tr("Schlüssel im Schlüsselbund nicht gefunden (gesperrt?)")
_GRUND_UNLESBAR = tr("nicht entschlüsselbar")
_WEBKIT_START = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _webkit_zeit(us) -> datetime | None:
    try:
        us = int(us or 0)
    except (TypeError, ValueError):
        return None
    return _WEBKIT_START + timedelta(microseconds=us) if us > 0 else None


def _chromium_schluessel(passwort: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    return PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=b"saltysalt", iterations=1).derive(passwort)


def _chromium_entschluesseln(wert: bytes, schluessel: dict[bytes, bytes]) -> str | None:
    """v10 (fester Schlüssel „peanuts“) und v11 (Schlüssel aus dem Schlüsselbund), AES-128-CBC."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if not wert:
        return ""
    kopf = wert[:3]
    k = schluessel.get(kopf)
    if k is None:
        return None
    entschl = Cipher(algorithms.AES(k), modes.CBC(b" " * 16)).decryptor()
    entp = padding.PKCS7(128).unpadder()
    try:
        roh = entschl.update(wert[3:]) + entschl.finalize()
        roh = entp.update(roh) + entp.finalize()
        return roh.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _chromium_v11_passwort(app: str, cancellable=None) -> bytes | None:
    """„Chromium/Chrome Safe Storage“ aus dem Schlüsselbund (kann die Entsperr-Abfrage auslösen)."""
    try:
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
    except (ImportError, ValueError):
        return None
    for schema_name in ("chrome_libsecret_os_crypt_password_v2", "chrome_libsecret_os_crypt_password_v1"):
        schema = Secret.Schema.new(schema_name, Secret.SchemaFlags.DONT_MATCH_NAME,
                                   {"application": Secret.SchemaAttributeType.STRING})
        try:
            pw = Secret.password_lookup_sync(schema, {"application": app}, cancellable)
        except Exception:  # noqa: BLE001 – kein Secret Service
            pw = None
        if pw:
            return pw.encode("utf-8")
    return None


UNLESBAR = "?"


def _chromium_notizen(con) -> list[tuple[int, bytes]]:
    """(Zeile des Zugangs, verschlüsselte Notiz); ältere Browser haben die Tabelle nicht."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'password_notes'").fetchone():
        return []
    return [(z, bytes(w or b"")) for z, w in con.execute("SELECT parent_id, value FROM password_notes")]


def _notiz_text(notizen: list[bytes], schluessel) -> tuple[str | None, bool]:
    """(Text, ist etwas unlesbar?)"""
    texte, unlesbar = [], False
    for n in notizen:
        try:
            t = _chromium_entschluesseln(n, schluessel)
        except ValueError:                         # beschädigt
            t = None
        unlesbar = unlesbar or t is None
        if t:
            texte.append(t)
    return "\n\n".join(texte) or None, unlesbar


def _notiz_pruefwert(text: str | None, unlesbar: bool) -> frozenset[str]:
    from tresorwart.modell import merkmale
    return frozenset({UNLESBAR}) if unlesbar else merkmale(text)


def chromium_zeilen(quelle: Quelle, v11_passwort=None, abbruch: Abbruch | None = None,
                    dateien=("Login Data", "Login Data For Account")):
    """Alle Zugänge entschlüsselt: [(uri, benutzer, passwort, geändert, ref, Datum belegt,
    Notiz-Prüfwert)], Anzahl unlesbar, Grund. Der Aufrufer muss die Liste nach Gebrauch leeren."""
    abbruch = abbruch or Abbruch()
    if v11_passwort is None:
        def v11_passwort(app):
            return _chromium_v11_passwort(app, abbruch.cancellable)
    profil = Path(quelle.pfad)
    tmp = _privates_verzeichnis()
    try:
        zeilen = []
        notizen: dict[str, list[bytes]] = {}
        for dateiname in dateien:
            quelle_db = profil / dateiname
            if not quelle_db.is_file():
                continue
            kopie = os.path.join(tmp, "db")
            shutil.copyfile(quelle_db, kopie)
            for zusatz in ("-wal", "-journal"):
                if (profil / (dateiname + zusatz)).is_file():
                    shutil.copyfile(profil / (dateiname + zusatz), kopie + zusatz)
            try:
                con = sqlite3.connect(kopie)
                try:
                    spalten = {r[1] for r in con.execute("PRAGMA table_info(logins)")}
                    zeit = "date_password_modified" if "date_password_modified" in spalten else "date_created"
                    zeilen += con.execute(
                        f"SELECT origin_url, username_value, password_value, {zeit}, date_created, "  # noqa: S608
                        "? || '#' || rowid FROM logins WHERE blacklisted_by_user = 0", (dateiname,)).fetchall()
                    for zeile, wert in _chromium_notizen(con):
                        notizen.setdefault(f"{dateiname}#{zeile}", []).append(wert)
                finally:
                    con.close()
            except sqlite3.Error as e:
                raise QuelleFehler(tr("{quelle}: Datenbank nicht lesbar").format(quelle=quelle.name)) from e
            for f in os.listdir(tmp):
                os.unlink(os.path.join(tmp, f))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    schluessel = {b"v10": _chromium_schluessel(b"peanuts")}
    ohne_v11 = False
    if any(w[:3] == b"v11" for w in [bytes(z[2] or b"") for z in zeilen] + [n for ns in notizen.values() for n in ns]):
        pw = v11_passwort(quelle.app)
        abbruch.pruefen()
        if pw is None:
            ohne_v11 = True
        else:
            schluessel[b"v11"] = _chromium_schluessel(pw)
    out, unlesbar = [], 0
    for uri, benutzer, wert, geaendert, angelegt, ref in zeilen:
        pw = _chromium_entschluesseln(bytes(wert or b""), schluessel)
        if pw is None:
            unlesbar += 1
            continue
        out.append((uri, benutzer, pw, _webkit_zeit(geaendert) or _webkit_zeit(angelegt), ref,
                    # beim Import sind beide Zeiten gleich; eine Minute Luft
                    bool(geaendert and angelegt and geaendert - angelegt > 60_000_000),
                    _notiz_pruefwert(*_notiz_text(notizen.get(ref, []), schluessel))))
        pw = None  # noqa: F841
    zeilen.clear()
    grund = _GRUND_OHNE_SCHLUESSEL if ohne_v11 else _GRUND_UNLESBAR
    if unlesbar and not out:
        raise QuelleFehler((tr("{quelle}: Schlüssel im Schlüsselbund nicht gefunden (gesperrt?)") if ohne_v11
                            else tr("{quelle}: nicht entschlüsselbar")).format(quelle=quelle.name))
    return out, unlesbar, grund


def chromium_lesen(quelle: Quelle, staerke_fn, v11_passwort=None,
                   abbruch: Abbruch | None = None) -> list[FremdEintrag]:
    zeilen, unlesbar, grund = chromium_zeilen(quelle, v11_passwort, abbruch)
    try:
        out = []
        for uri, benutzer, pw, geaendert, ref, belegt, notiz in zeilen:
            out.append(_eintrag(quelle.name, uri, benutzer, pw, geaendert, staerke_fn, quelle_id=quelle.schluessel,
                                ref=ref))
            out[-1].datum_belegt, out[-1].beiwerk = belegt, notiz
    finally:
        zeilen.clear()
    if unlesbar:
        if grund == _GRUND_OHNE_SCHLUESSEL:
            hinweis = ntr("{n} Schlüssel im Schlüsselbund nicht gefunden (gesperrt?)",
                          "{n} Schlüssel im Schlüsselbund nicht gefunden (gesperrt?)", unlesbar)
        else:
            hinweis = ntr("{n} nicht entschlüsselbar", "{n} nicht entschlüsselbar", unlesbar)
        quelle.extra["hinweis"] = hinweis.format(n=unlesbar)
    return out


def chromium_klartext(quelle: Quelle, ref: str, abbruch: Abbruch, v11_passwort=None) -> Klartext:
    dateiname, _, rowid = ref.rpartition("#")
    if dateiname not in ("Login Data", "Login Data For Account") or not rowid.isdigit():
        raise QuelleFehler(tr("Ungültige Fundstelle"))
    profil = Path(quelle.pfad)
    tmp = _privates_verzeichnis()
    try:
        kopie = os.path.join(tmp, "db")
        shutil.copyfile(profil / dateiname, kopie)
        for zusatz in ("-wal", "-journal"):
            if (profil / (dateiname + zusatz)).is_file():
                shutil.copyfile(profil / (dateiname + zusatz), kopie + zusatz)
        con = sqlite3.connect(kopie)
        try:
            z = con.execute("SELECT origin_url, username_value, password_value FROM logins WHERE rowid = ?",
                            (int(rowid),)).fetchone()
            notizen = [w for zeile, w in _chromium_notizen(con) if zeile == int(rowid)]
        finally:
            con.close()
    except (OSError, sqlite3.Error) as e:
        raise QuelleFehler(tr("{quelle}: Datenbank nicht lesbar").format(quelle=quelle.name)) from e
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if z is None:
        raise QuelleFehler(tr("{quelle}: Zugang nicht mehr da – bitte neu einlesen").format(quelle=quelle.name))
    wert = bytes(z[2] or b"")
    schluessel = {b"v10": _chromium_schluessel(b"peanuts")}
    if any(w[:3] == b"v11" for w in (wert, *notizen)):
        pw = (v11_passwort or (lambda app: _chromium_v11_passwort(app, abbruch.cancellable)))(quelle.app)
        abbruch.pruefen()
        if pw is None:
            raise QuelleFehler(tr("{quelle}: Schlüssel im Schlüsselbund nicht gefunden (gesperrt?)").format(
                quelle=quelle.name))
        schluessel[b"v11"] = _chromium_schluessel(pw)
    klar = _chromium_entschluesseln(wert, schluessel)
    if klar is None:
        raise QuelleFehler(tr("{quelle}: nicht entschlüsselbar").format(quelle=quelle.name))
    k = Klartext(z[1] or "", klar, [z[0]] if z[0] else [])
    k.notizen, k.notiz_unlesbar = _notiz_text(notizen, schluessel)
    return k


# ----------------------------------------------------------------------------- Schlüsselbund
SCHLUESSELBUND_ID = "schluesselbund:GNOME-Schlüsselbund"

# Nur diese Schemas sind reine Web-Formular-Passwörter; alles andere (git, Mail-Konten, Remmina …)
# sind Zugangsdaten laufender Programme – die löscht das Bereinigen nie.
SCHLUESSELBUND_LOESCHBAR = {"org.epiphany.FormPassword"}

# Einträge, die Schlüssel für Programme sind, keine Zugangsdaten
_KEIN_ZUGANG_SCHEMAS = {
    "chrome_libsecret_os_crypt_password_v1", "chrome_libsecret_os_crypt_password_v2",
    "org.gnome.keyring.Note",
}
_KEIN_ZUGANG_LABELS = ("Safe Storage", "Login keyring", "Anmelde-Schlüsselbund")
# „service“/„domain“ sind oft Programmnamen (com.example.app) – keine Webadressen
_ADRESS_ATTRIBUTE = ("uri", "url", "origin", "origin_url", "action_url", "signon_realm", "server", "host")
_BENUTZER_ATTRIBUTE = ("username", "user", "username_value", "account", "login", "email")


def _uri_aus_attributen(attrs: dict) -> str:
    for k in _ADRESS_ATTRIBUTE:
        v = (attrs.get(k) or "").strip()
        if not v:
            continue
        if "://" in v:
            return v
        if "." in v and " " not in v:
            proto = attrs.get("protocol") or "https"
            return f"{proto}://{v}"
    return ""


def als_schluesselbund_eintrag(label: str, attrs: dict, geheimnis: str | None, geaendert, staerke_fn,
                               ref: str = ""):
    schema = attrs.get("xdg:schema", "")
    if not ist_schluesselbund_zugang(label, attrs, geheimnis):   # Programmschlüssel, binär …
        return None
    benutzer = next((attrs[k] for k in _BENUTZER_ATTRIBUTE if attrs.get(k)), "")
    e = _eintrag(tr("GNOME-Schlüsselbund"), _uri_aus_attributen(attrs), benutzer, geheimnis, geaendert,
                 staerke_fn, name=label or schema, quelle_id=SCHLUESSELBUND_ID, ref=ref)
    e.loeschbar = schema in SCHLUESSELBUND_LOESCHBAR
    return e


def schluesselbund_rohdaten(abbruch: Abbruch | None = None) -> list[tuple]:
    """Alle Passwort-Einträge: [(label, attrs, geheimnis, geändert, objektpfad)] – der Aufrufer
    leert die Liste nach Gebrauch."""
    abbruch = abbruch or Abbruch()
    c = abbruch.cancellable
    try:
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
    except (ImportError, ValueError) as e:
        raise QuelleFehler(tr("libsecret fehlt")) from e
    try:
        Secret.Service.disconnect()        # frisch verbinden: die geteilte Verbindung hält alte Einträge
        dienst = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS,
                                         c)
    except Exception as e:  # noqa: BLE001
        raise QuelleFehler(tr("Schlüsselbund-Dienst nicht erreichbar")) from e
    out: list[tuple] = []
    gesperrt_geblieben = 0
    for sammlung in dienst.get_collections() or []:
        abbruch.pruefen()
        if sammlung.get_object_path().endswith("/session"):
            continue
        if sammlung.get_locked():
            try:
                dienst.unlock_sync([sammlung], c)        # zeigt die Entsperr-Abfrage des Systems
            except Exception:  # noqa: BLE001
                pass
            abbruch.pruefen()
            sammlung.refresh()
            if sammlung.get_locked():
                gesperrt_geblieben += 1
                continue
        try:
            sammlung.load_items_sync(c)
        except Exception:  # noqa: BLE001
            continue
        for item in sammlung.get_items() or []:
            abbruch.pruefen()
            try:
                item.load_secret_sync(c)
                wert = item.get_secret()
                geheimnis = wert.get_text() if wert is not None else None
            except Exception:  # noqa: BLE001
                continue
            geaendert = item.get_modified()
            out.append((item.get_label(), dict(item.get_attributes() or {}), geheimnis,
                        datetime.fromtimestamp(geaendert, timezone.utc) if geaendert else None,
                        item.get_object_path()))
            geheimnis = None  # noqa: F841
    if gesperrt_geblieben and not out:
        raise QuelleFehler(tr("Schlüsselbund bleibt gesperrt"))
    return out


def ist_schluesselbund_zugang(label: str, attrs: dict, geheimnis) -> bool:
    schema = attrs.get("xdg:schema", "")
    return not (schema in _KEIN_ZUGANG_SCHEMAS or any(t in (label or "") for t in _KEIN_ZUGANG_LABELS)
                or geheimnis is None)


def schluesselbund_lesen(staerke_fn, abbruch: Abbruch | None = None) -> list[FremdEintrag]:
    roh = schluesselbund_rohdaten(abbruch)
    out: list[FremdEintrag] = []
    try:
        for label, attrs, geheimnis, geaendert, pfad in roh:
            e = als_schluesselbund_eintrag(label, attrs, geheimnis, geaendert, staerke_fn, ref=pfad)
            if e is not None:
                out.append(e)
    finally:
        roh.clear()
    return out


def schluesselbund_klartext(ref: str, abbruch: Abbruch) -> Klartext:
    try:
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret
    except (ImportError, ValueError) as e:
        raise QuelleFehler(tr("libsecret fehlt")) from e
    c = abbruch.cancellable
    try:
        dienst = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS, c)
    except Exception as e:  # noqa: BLE001
        raise QuelleFehler(tr("Schlüsselbund-Dienst nicht erreichbar")) from e
    for sammlung in dienst.get_collections() or []:
        if not ref.startswith(sammlung.get_object_path() + "/"):
            continue
        if sammlung.get_locked():
            try:
                dienst.unlock_sync([sammlung], c)
            except Exception:  # noqa: BLE001
                pass
            abbruch.pruefen()
            sammlung.refresh()
        try:
            sammlung.load_items_sync(c)
        except Exception:  # noqa: BLE001
            break
        for item in sammlung.get_items() or []:
            if item.get_object_path() != ref:
                continue
            try:
                item.load_secret_sync(c)
                wert = item.get_secret()
                geheimnis = wert.get_text() if wert is not None else None
            except Exception as e:  # noqa: BLE001
                raise QuelleFehler(tr("Schlüsselbund-Eintrag nicht lesbar")) from e
            if geheimnis is None:
                raise QuelleFehler(tr("Schlüsselbund-Eintrag ist kein Passwort"))
            attrs = dict(item.get_attributes() or {})
            benutzer = next((attrs[k] for k in _BENUTZER_ATTRIBUTE if attrs.get(k)), "")
            uri = _uri_aus_attributen(attrs)
            return Klartext(benutzer, geheimnis, [uri] if uri else [], item.get_label() or "")
    raise QuelleFehler(tr("Schlüsselbund-Eintrag nicht mehr da – bitte neu einlesen"))
