"""Konten und Pfade. In den Dateien steht nichts Geheimes (Server, E-Mail, Eintrags-IDs).

Ein Konto (intern „Profil“) = ein Tresor mit eigenem bw-Datenverzeichnis.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from tresorwart.i18n import tr

_PROFIL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# Kontoarten
ART_BITWARDEN = "bitwarden"
ART_KEEPASS = "keepass"
ART_FIREFOX = "firefox"
ART_CHROMIUM = "chromium"
ART_SCHLUESSELBUND = "schluesselbund"
ARTEN_LOKAL = (ART_FIREFOX, ART_CHROMIUM, ART_SCHLUESSELBUND)   # Browser/Schlüsselbund als Tresor
ARTEN_SCHREIBBAR = (ART_BITWARDEN, ART_KEEPASS) + ARTEN_LOKAL

# Anbieter für die Einrichtung (Name, Server-URL oder None = eigene Adresse, Art)
ANBIETER = [
    (tr("Bitwarden (USA)"), "https://vault.bitwarden.com", ART_BITWARDEN),
    (tr("Bitwarden (EU)"), "https://vault.bitwarden.eu", ART_BITWARDEN),
    (tr("Eigener Server"), None, ART_BITWARDEN),
    (tr("KeePass-Datei (KeePassXC)"), None, ART_KEEPASS),
    (tr("Firefox-Profil"), None, ART_FIREFOX),
    (tr("Chrome/Chromium-Profil"), None, ART_CHROMIUM),
    (tr("GNOME-Schlüsselbund"), None, ART_SCHLUESSELBUND),
]
ART_TEXT = {ART_FIREFOX: "Firefox", ART_CHROMIUM: "Chromium", ART_SCHLUESSELBUND: tr("Schlüsselbund")}

# Anmeldewege: (Schlüssel, Beschriftung, bw --method oder None)
ANMELDEWEGE = [
    ("passwort", tr("Nur Hauptpasswort"), None),
    ("app", tr("+ Authenticator-App"), 0),
    ("email", tr("+ Code per E-Mail"), 1),
    ("yubikey", tr("+ YubiKey (OTP)"), 3),
    ("apikey", tr("API-Schlüssel"), None),
]
ANMELDEWEG_METHODE = {k: m for k, _, m in ANMELDEWEGE}


def _xdg(name: str, standard: str) -> Path:
    return Path(os.environ.get(name) or Path.home() / standard)


def profil_pruefen(profil: str) -> str:
    if not _PROFIL_RE.match(profil):
        raise ValueError(tr("Profilname nur aus a–z, 0–9, - und _"))
    return profil


def server_name(url: str | None) -> str:
    """Lesbarer Servername für die Anzeige."""
    if not url:
        return tr("Bitwarden (USA)")
    url = url.rstrip("/")
    for name, u, _ in ANBIETER:
        if u and url == u:
            return name
    return urlsplit(url).netloc or url


_ENTWICKLUNG = False


def entwicklung_setzen(an: bool = True) -> None:
    """--profil: Konten getrennt von den normalen ablegen (eigene Ordner, nie in der Kontenliste)."""
    global _ENTWICKLUNG
    _ENTWICKLUNG = an


def _konfig_dir() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "tresorwart"


def _daten_basis() -> Path:
    b = _xdg("XDG_DATA_HOME", ".local/share") / "tresorwart"
    return b / "entwicklung" if _ENTWICKLUNG else b


@dataclass
class Profil:
    name: str = "standard"
    art: str = ART_BITWARDEN
    anzeige: str = ""                  # vom Nutzer vergebener Name; leer = aus E-Mail/Server
    server: str = ""
    email: str = ""
    anmeldeweg: str = "passwort"
    ca_datei: str = ""                 # eigene Zertifizierungsstelle (selbstsigniert), optional
    datei: str = ""                    # KeePass: Pfad der .kdbx
    schluesseldatei: str = ""          # KeePass: optionale Schlüsseldatei
    browser_app: str = ""              # Chromium: Name im Schlüsselbund („chromium“, „chrome“ …)
    leerlauf_minuten: int = 5          # System im Leerlauf
    app_leerlauf_minuten: int = 15     # keine Bedienung der App
    alt_tage: int = 365
    sortierung: str = "dringlich"      # Liste: dringlich | seite | name | alt | neu
    zweifa_extern: list[str] = field(default_factory=list)
    extra_wichtig: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def pfad(name: str) -> Path:
        ordner = "entwicklung" if _ENTWICKLUNG else "profile"
        return _konfig_dir() / ordner / f"{profil_pruefen(name)}.json"

    @property
    def titel(self) -> str:
        if self.anzeige:
            return self.anzeige
        if self.email:
            return self.email
        if self.art == ART_KEEPASS and self.datei:
            return Path(self.datei).stem
        if self.art == ART_SCHLUESSELBUND:
            return tr("GNOME-Schlüsselbund")
        if self.art in ARTEN_LOKAL and self.datei:
            return f"{ART_TEXT[self.art]} ({Path(self.datei).name})"
        return tr("Neues Konto")

    @property
    def untertitel(self) -> str:
        if self.art == ART_SCHLUESSELBUND:
            return tr("Schlüsselbund · Formular-Passwörter")
        if self.art in ARTEN_LOKAL:
            return f"{ART_TEXT[self.art]} · {self.datei}" if self.datei else tr("noch nicht eingerichtet")
        if self.art == ART_KEEPASS:
            return f"KeePass · {Path(self.datei).name}" if self.datei else tr("noch nicht eingerichtet")
        return server_name(self.server) if (self.server or self.email) else tr("noch nicht eingerichtet")

    @property
    def datenverzeichnis(self) -> Path:
        return _daten_basis() / self.name

    @property
    def stick_datei(self) -> Path:
        """Mit dem USB-Schlüssel versiegeltes Hauptpasswort (nur vorhanden, wenn eingerichtet)."""
        return self.datenverzeichnis / "stick.json"

    @property
    def bw_verzeichnis(self) -> Path:
        # TRESORWART_BW_DATEN: nur für Entwicklung/Testumgebung (nur zusammen mit --profil)
        if _ENTWICKLUNG and os.environ.get("TRESORWART_BW_DATEN"):
            return Path(os.environ["TRESORWART_BW_DATEN"])
        return self.datenverzeichnis / "bw"

    @staticmethod
    def cache_verzeichnis() -> Path:
        return _xdg("XDG_CACHE_HOME", ".cache") / "tresorwart"

    @classmethod
    def laden(cls, name: str) -> "Profil":
        p = cls.pfad(name)
        daten = {}
        if p.exists():
            try:
                daten = json.loads(p.read_text())
            except (OSError, ValueError):
                daten = {}
        bekannt = {k: v for k, v in daten.items() if k in cls.__dataclass_fields__ and k != "name"}
        return cls(name=name, **bekannt)

    def gespeichert(self) -> bool:
        return self.pfad(self.name).exists()

    def speichern(self) -> None:
        daten = asdict(self)
        daten.pop("name")
        # nur für den eigenen Benutzer lesbar: E-Mail, Server und Pfade gehen andere nichts an
        _privat_schreiben(self.pfad(self.name), json.dumps(daten, indent=2, ensure_ascii=False))

    def art_wechseln(self, neue_art: str) -> bool:
        """Kontoart setzen; beim Wechsel weg von Bitwarden die Bitwarden-Felder leeren.

        Löscht selbst nichts. Gibt zurück, ob eine lokale bw-Kopie des früheren Kontos
        übrig ist, die man (nach Rückfrage) mit bw_reste_loeschen() entfernen kann."""
        alt, self.art = self.art, neue_art
        if alt != ART_BITWARDEN or neue_art == ART_BITWARDEN:
            return False
        self.server = self.email = self.ca_datei = ""
        self.anmeldeweg = "passwort"
        return self._bw_reste() is not None

    def _bw_reste(self) -> Path | None:
        """Das eigene bw-Verzeichnis dieses Kontos, falls es überhaupt löschbar wäre: nur im
        Profilordner, nie über Verknüpfungen, nie ein umgelenktes (Testumgebung)."""
        if self.art == ART_BITWARDEN:
            return None
        d = self.bw_verzeichnis
        if (d == self.datenverzeichnis / "bw" and self.datenverzeichnis.parent == _daten_basis()
                and d.is_dir() and not d.is_symlink() and not self.datenverzeichnis.is_symlink()):
            return d
        return None

    def bw_reste_hindernis(self) -> str | None:
        """Warum die lokale bw-Kopie gerade nicht gelöscht werden darf (None = darf)."""
        d = self._bw_reste()
        if d is None:
            return tr("Keine lokale Bitwarden-Kopie (mehr) vorhanden.")
        return bw_daten_in_benutzung(d)

    def bw_reste_loeschen(self) -> None:
        """Nur die lokale, verschlüsselte bw-Kopie (Anmeldung + Tresor-Zwischenspeicher)
        löschen. Server-Tresor, KeePass-Dateien, Browserprofile, Schlüsselbund: unberührt.
        Prüft unmittelbar vorher erneut; wirft RuntimeError mit dem Grund, wenn nicht."""
        grund = self.bw_reste_hindernis()
        if grund:
            raise RuntimeError(grund)
        shutil.rmtree(self._bw_reste())

    def entfernen(self) -> None:
        """Einstellungen und lokale (verschlüsselte) bw-Daten dieses Kontos löschen.

        Der Tresor auf dem Server bleibt unberührt. Ein per TRESORWART_BW_DATEN
        umgelenktes Verzeichnis (Testumgebung) wird nie gelöscht. Liegt bei einem
        Nicht-Bitwarden-Konto noch eine angemeldete oder benutzte bw-Kopie, wird gar nichts
        gelöscht (RuntimeError mit Grund).
        """
        eigenes_bw = self.datenverzeichnis / "bw"   # das eigene, auch wenn TRESORWART_BW_DATEN umlenkt
        if self.art != ART_BITWARDEN and eigenes_bw.is_dir() and not eigenes_bw.is_symlink():
            grund = bw_daten_in_benutzung(eigenes_bw)
            if grund:
                raise RuntimeError(grund + " " + tr("Konto wurde nicht entfernt."))
        try:
            self.pfad(self.name).unlink()
        except FileNotFoundError:
            pass
        d = self.datenverzeichnis
        if d.parent == _daten_basis() and d.is_dir() and not d.is_symlink():
            shutil.rmtree(d)
        if zuletzt() == self.name:
            try:
                (_konfig_dir() / "zuletzt").unlink()
            except FileNotFoundError:
                pass
        a = Allgemein.laden()
        if a.haupttresor == self.name:
            a.haupttresor = ""
            a.speichern()


def bw_daten_in_benutzung(d: Path) -> str | None:
    """Ist das bw-Verzeichnis noch angemeldet oder von einem bw-Prozess in Benutzung?

    Gibt einen Grund zurück (dann nichts löschen) oder None. Im Zweifel (unlesbar) gilt es
    als benutzt."""
    datei = d / "data.json"
    if datei.exists():
        try:
            daten = json.loads(datei.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return tr("Der Anmeldestand der lokalen Bitwarden-Kopie lässt sich nicht lesen.")
        if not isinstance(daten, dict):
            return tr("Der Anmeldestand der lokalen Bitwarden-Kopie lässt sich nicht lesen.")
        angemeldet = bool(daten.get("global_account_activeAccountId")) or bool(daten.get("activeUserId")) or any(
            v for k, v in daten.items()
            if k.endswith("_token_accessToken"))     # refreshToken bleibt bei bw nach logout stehen
        if angemeldet:
            return tr("Das frühere Bitwarden-Konto ist in dieser Kopie noch angemeldet.")
    ziel = os.fsencode(f"BITWARDENCLI_APPDATA_DIR={d}")
    ziel_real = os.fsencode(f"BITWARDENCLI_APPDATA_DIR={os.path.realpath(d)}")
    for eintrag in Path("/proc").iterdir():
        if not eintrag.name.isdigit():
            continue
        try:
            umgebung = (eintrag / "environ").read_bytes().split(b"\0")
        except OSError:
            continue        # fremde Prozesse: nicht lesbar – bw läuft ohnehin als eigener Benutzer
        if ziel in umgebung or ziel_real in umgebung:
            return tr("Ein Bitwarden-Prozess (Sync oder Schreibvorgang) benutzt die lokale Kopie noch.")
    return None


def gleicher_speicher(a: "Profil", b: "Profil") -> bool:
    """Zeigen zwei Konten auf denselben Tresor (gleiche KeePass-Datei, auch über Verknüpfungen,
    oder dasselbe Bitwarden-Konto)? Im Zweifel ja – dann darf das eine nie Nebenspeicher des
    anderen sein (sonst wäre alles „gleich“ und würde beim Bereinigen gelöscht)."""
    if a.name == b.name:
        return True
    if a.art != b.art:
        return False
    if a.art == ART_SCHLUESSELBUND:
        return True
    if a.art in (ART_KEEPASS, ART_FIREFOX, ART_CHROMIUM):
        try:
            return os.path.realpath(os.path.expanduser(a.datei)) == os.path.realpath(os.path.expanduser(b.datei)) \
                or os.path.samefile(os.path.expanduser(a.datei), os.path.expanduser(b.datei))
        except OSError:
            return False
    srv = lambda p: (p.server or "").strip().rstrip("/").lower()  # noqa: E731
    mail = lambda p: (p.email or "").strip().lower()  # noqa: E731
    return srv(a) == srv(b) and (mail(a) == mail(b) or not mail(a) or not mail(b))


def alle_profile() -> list[Profil]:
    """Alle eingerichteten Konten (ohne Demo), nach Titel sortiert."""
    ordner = _konfig_dir() / "profile"
    namen = []
    if ordner.is_dir():
        for p in ordner.glob("*.json"):
            if _PROFIL_RE.match(p.stem) and p.stem != "demo":
                namen.append(p.stem)
    return sorted((Profil.laden(n) for n in namen), key=lambda p: (p.titel.lower(), p.name))


def neuer_name() -> str:
    vorhanden = {p.name for p in alle_profile()}
    while True:
        n = f"konto-{secrets.token_hex(3)}"
        if n not in vorhanden:
            return n


def zuletzt() -> str | None:
    try:
        n = (_konfig_dir() / "zuletzt").read_text().strip()
    except OSError:
        return None
    return n if _PROFIL_RE.match(n) else None


def zuletzt_merken(name: str) -> None:
    d = _konfig_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = d / "zuletzt.tmp"
    tmp.write_text(profil_pruefen(name))
    os.replace(tmp, d / "zuletzt")


def start_profil() -> str:
    """Zuletzt benutztes Konto, sonst das erste vorhandene, sonst „standard“."""
    z = zuletzt()
    if z and Profil.pfad(z).exists():
        return z
    alle = alle_profile()
    return alle[0].name if alle else "standard"


def _privat_schreiben(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


_FLUECHTIGER_SCHLUESSEL = secrets.token_bytes(32)


def _installationsschluessel(fluechtig: bool = False) -> bytes:
    if fluechtig:
        return _FLUECHTIGER_SCHLUESSEL
    p = _konfig_dir() / "installationsschluessel"
    try:
        roh = bytes.fromhex(p.read_text().strip())
        if len(roh) == 32:
            return roh
    except (OSError, ValueError):
        pass
    roh = secrets.token_bytes(32)
    _privat_schreiben(p, roh.hex())
    return roh


def _alter_schluessel(key: bytes, ziel, sha1: str) -> tuple[str, str]:
    """(Schlüssel aus Eintrags-ID oder Host + Benutzer, 12-Bit-Marke des Passworts)"""
    import hashlib
    import hmac
    text = f"alter|id|{ziel}" if isinstance(ziel, str) else f"alter|host|{ziel[0]}|{ziel[1].strip().casefold()}"
    return (hmac.new(key, text.encode(), hashlib.sha256).hexdigest()[:32],
            hmac.new(key, f"{text}|{sha1}".encode(), hashlib.sha256).hexdigest()[:3])


# ----------------------------------------------------------------- Überführung
# Was beim Aufräumen mit doppelten Einträgen im Nebenspeicher passiert (Markieren nur KeePass)
UMGANG_MARKIEREN, UMGANG_LOESCHEN = "markieren", "loeschen"
# Übersetzer: Name der KeePass-Gruppe für übernommene Einträge
STANDARD_GRUPPE = tr("In Tresor übernommen")


@dataclass
class Nebenspeicher:
    """Einstellung je Nebenspeicher (Schlüssel = Quelle.schluessel)."""
    gruppe: str = STANDARD_GRUPPE      # nur KeePass: Zielgruppe fürs Markieren
    aufgeloest: str = ""               # nur Browser: Datum (ISO), an dem er als Passwortspeicher aufgelöst wurde


@dataclass
class Allgemein:
    """Kontoübergreifende Einstellungen: welcher Tresor ist der Haupttresor, wie wird mit
    Nebenspeichern verfahren, welche Fälle sind ignoriert (nur Prüfwerte aus Seite + Benutzer)."""
    haupttresor: str = ""                                   # Profilname
    nebenspeicher: dict[str, dict] = field(default_factory=dict)
    ignoriert: list[str] = field(default_factory=list)      # HMAC-Prüfwerte, siehe ignorier_schluessel
    ordner_regeln: list[dict] = field(default_factory=list)  # [{ordner, muster}], leer = Grundauswahl
    # Wie alt ein übernommenes Passwort wirklich ist: der Tresor kennt nur den Tag der Übernahme, und damit gälte
    # ein aktuelleres Passwort aus einem weiteren Speicher als „veraltet“. Siehe pw_daten_merken
    # EN: true age of imported passwords; the vault only knows the import date
    alter: dict[str, list[str]] = field(default_factory=dict)
    fluechtig: bool = field(default=False, repr=False, compare=False)   # Demo: nie speichern

    @staticmethod
    def pfad() -> Path:
        return _konfig_dir() / ("entwicklung-allgemein.json" if _ENTWICKLUNG else "allgemein.json")

    @classmethod
    def laden(cls, fluechtig: bool = False) -> "Allgemein":
        try:
            daten = {} if fluechtig else json.loads(cls.pfad().read_text())
        except (OSError, ValueError):
            daten = {}
        bekannt = {k: v for k, v in daten.items() if k in cls.__dataclass_fields__ and k != "fluechtig"}
        bekannt["fluechtig"] = fluechtig
        a = cls(**bekannt)
        if not isinstance(a.nebenspeicher, dict):
            a.nebenspeicher = {}
        if not isinstance(a.ignoriert, list):
            a.ignoriert = []
        if not isinstance(a.ordner_regeln, list):
            a.ordner_regeln = []
        if not isinstance(a.alter, dict):
            a.alter = {}
        return a

    def speichern(self) -> None:
        if self.fluechtig:
            return
        daten = asdict(self)
        daten.pop("fluechtig", None)
        _privat_schreiben(self.pfad(), json.dumps(daten, indent=2, ensure_ascii=False))

    def ignorier_schluessel(self, text: str) -> str:
        """Prüfwert für „ignorieren“: HMAC mit einem zufälligen Schlüssel dieser Installation,
        damit die Datei nicht verrät, bei welchen Seiten es Konten gibt."""
        import hashlib
        import hmac
        return hmac.new(_installationsschluessel(self.fluechtig), text.encode(), hashlib.sha256).hexdigest()[:32]

    def pw_daten_merken(self, daten: list[tuple]) -> None:
        """daten: (Ziel, Prüfwert, Datum oder None, belegt); Ziel = Eintrags-ID oder (Host, Benutzer).
        Vor dem Schreiben aufrufen, damit auch ein Abbruch nichts verliert. Je Ziel die letzten vier
        (kommen auf einmal mehr, etwa beim Zusammenführen, dann alle). „!“ = belegt, „~“ = nicht belegt.
        Vom Passwort steht nur eine 12-Bit-Marke in der Datei: genug, um zu erkennen, ob es noch dasselbe
        ist; wer die Datei kopiert, kann damit Vermutungen nur grob aussieben.
        EN: only a 12-bit tag of the password is stored – enough to notice a change, of little use for guessing."""
        alter = {k: list(v) for k, v in self.alter.items() if isinstance(v, list)}
        key = _installationsschluessel(self.fluechtig)
        neue: dict[str, int] = {}
        for ziel, sha1, datum, belegt in daten:
            if not sha1:
                continue
            k, marke = _alter_schluessel(key, ziel, sha1)
            wert = f"{marke}{'!' if belegt and datum else '~'}{datum.isoformat() if datum else ''}"
            neue[k] = neue.get(k, 0) + 1
            alter[k] = [x for x in alter.get(k, []) if str(x)[:3] != marke][-max(3, neue[k] - 1):] + [wert]
        vorher, self.alter = self.alter, alter
        try:
            self.speichern()
        except OSError:
            self.alter = vorher
            raise

    def pw_daten_anwenden(self, eintraege: list) -> None:
        """Trägt das wirkliche Passwortdatum ein, solange der Eintrag noch das übernommene Passwort hat."""
        from datetime import datetime, timezone
        daten = self.alter            # wird nie verändert, nur ersetzt (siehe oben)
        if not daten:
            return
        key = _installationsschluessel(self.fluechtig)

        def wert(ziel, sha1) -> str | None:
            k, marke = _alter_schluessel(key, ziel, sha1)
            liste = daten.get(k)
            return next((str(x)[3:] for x in liste if str(x)[:3] == marke), None) if isinstance(liste, list) else None
        for e in eintraege:
            if not e.pw_sha1:
                continue
            w = wert(e.id, e.pw_sha1)
            for h in e.hosts if w is None else []:
                w = wert((h, e.benutzer), e.pw_sha1)
                if w is not None:
                    break
            if w is None:
                continue
            # ohne (lesbares) Datum: das des Tresors bleibt stehen, gilt aber als nicht belegt
            e.pw_datum_belegt = False
            try:
                d = datetime.fromisoformat(w[1:])
            except ValueError:
                continue
            e.pw_geaendert = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            e.pw_datum_belegt = w.startswith("!")

    def neben(self, schluessel: str) -> Nebenspeicher:
        roh = self.nebenspeicher.get(schluessel) or {}
        return Nebenspeicher(**{k: v for k, v in roh.items() if k in Nebenspeicher.__dataclass_fields__})

    def neben_setzen(self, schluessel: str, n: Nebenspeicher) -> None:
        self.nebenspeicher[schluessel] = asdict(n)
        self.speichern()
