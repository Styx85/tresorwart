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

import base64
import copy
import hashlib
import os
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field

from tresorwart.bwclient import BwFehler, SchonVorhanden, VonHandNoetig  # noqa: F401 (für Aufrufer)
from tresorwart.i18n import ntr, tr
from tresorwart.modell import totp_werte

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
    ordner_vorher: dict[str, str | None] = field(default_factory=dict)   # Bitwarden: Eintrag → alte Ordner-ID
    neue_ordner: list[str] = field(default_factory=list)            # Bitwarden: dabei angelegte Ordner
    # Bitwarden: gelöschte leere Ordner (ID, Name, gab es daneben noch einen gleichnamigen?)
    ordner_weg: list[tuple[str, str, bool]] = field(default_factory=list)
    nr: int = 0


FELD_TOTP_DUBLETTE = "Einmalcode (Dublette)"


@dataclass
class Merkmale:
    """Neutrale Sicht auf einen Eintrag fürs Zusammenführen (nur im Schreib-Faden, kurz gehalten).
    EN: neutral view of an entry for merging (only in the writer thread, held briefly)."""
    id: str
    name: str
    passwort: str = field(repr=False)
    totp: str = field(repr=False)
    notizen: str = field(repr=False)
    felder: list[tuple[str, str, int]] = field(repr=False)   # (Name, Wert, Typ: 0 Text, 1 verborgen, 2 Ja/Nein)
    ordner: str = ""                             # Ordner-ID bzw. KeePass-Gruppenpfad
    ordner_name: str = ""
    geaendert: str = ""                          # Anzeige-Datum
    benutzer: str = ""
    adressen: list[str] = field(default_factory=list)
    favorit: bool = False


@dataclass
class Konflikt:
    """Ein Feld, das sich zwischen den Dubletten unterscheidet – die Wahl trifft der Mensch.
    optionen: (Eintrags-ID, Anzeige). Passwörter und Einmalcodes erscheinen nie im Klartext.
    EN: a field that differs between duplicates – the human chooses. Passwords and one-time codes
    are never shown in plain text."""
    schluessel: str                              # name | passwort | totp | notizen | ordner | feld:<Name>
    titel: str
    optionen: list[tuple[str, str]]
    mit_alle: bool = False                       # Notizen: „alle zusammen“ möglich


def konflikte(eintraege: list[Merkmale]) -> list[Konflikt]:
    """Felder mit mehreren verschiedenen, nicht leeren Werten. Ein leerer Wert ist kein Konflikt
    (dann wird einfach ergänzt). Reihenfolge der Optionen = Reihenfolge der Einträge.
    EN: fields with several different non-empty values; an empty value is not a conflict."""
    namen = [m.name for m in eintraege]
    gleiche_namen = len(set(namen)) < len(namen)

    def etikett(m: Merkmale) -> str:
        t = f"„{m.name}“"
        if gleiche_namen:
            t += f" ({eintraege.index(m) + 1})"
        if m.geaendert:
            t += " · " + tr("geändert {datum}").format(datum=m.geaendert)
        return t

    def verschieden(werte, genau: bool = False) -> list[tuple[Merkmale, str]]:
        out, gesehen = [], set()
        for m, w in werte:
            w = (w or "") if genau else (w or "").strip()
            if w and w not in gesehen:
                gesehen.add(w)
                out.append((m, w))
        return out if len(out) > 1 else []

    k: list[Konflikt] = []
    if v := verschieden((m, m.name) for m in eintraege):
        k.append(Konflikt("name", tr("Name"), [(m.id, w) for m, w in v]))
    if v := verschieden(((m, m.benutzer) for m in eintraege), genau=True):
        k.append(Konflikt("benutzer", tr("Benutzer"), [(m.id, w) for m, w in v]))
    if v := verschieden(((m, m.passwort) for m in eintraege), genau=True):
        k.append(Konflikt("passwort", tr("Passwort (die anderen bleiben als verborgenes Feld erhalten)"),
                          [(m.id, etikett(m)) for m, _ in v]))
    if v := verschieden(((m, m.totp) for m in eintraege), genau=True):
        k.append(Konflikt("totp", tr("Einmalcode (TOTP) – die anderen bleiben als verborgenes Feld erhalten"),
                          [(m.id, etikett(m)) for m, _ in v]))
    if v := verschieden((m, m.notizen) for m in eintraege):
        k.append(Konflikt("notizen", tr("Notizen"),
                          [(m.id, etikett(m) + "\n" + (w[:300] + ("…" if len(w) > 300 else ""))) for m, w in v],
                          mit_alle=True))
    if v := verschieden((m, m.ordner) for m in eintraege):
        k.append(Konflikt("ordner", tr("Ordner"), [(m.id, m.ordner_name or w) for m, w in v]))
    feldnamen = list(dict.fromkeys(n for m in eintraege for n, _w, _t in m.felder))
    for n in feldnamen:
        werte = [(m, next((w for fn, w, _t in m.felder if fn == n and w), "")) for m in eintraege]
        typ = 1 if any(t == 1 for m in eintraege for fn, _w, t in m.felder if fn == n) else 0
        if v := verschieden(werte):
            k.append(Konflikt(f"feld:{n}", tr("Feld „{name}“").format(name=n),
                              [(m.id, etikett(m) + ": " + (w if typ != 1 else "••••••")) for m, w in v]))
    return k


@dataclass
class Zeile:
    """Eine Zeile der Vergleichstabelle: ein Feld, je Eintrag ein Anzeigewert (ohne Geheimnisse).
    EN: one row of the comparison table: one field, one display value per entry (no secrets)."""
    schluessel: str
    titel: str
    werte: list[str]
    wahl: bool = False                           # Werte unterscheiden sich → Mensch wählt
    mit_alle: bool = False


@dataclass
class Vergleich:
    spalten: list[tuple[str, str, str]]          # (Eintrags-ID, Name, Untertitel)
    zeilen: list[Zeile]
    konflikte: list[Konflikt]
    # zum Bearbeiten im Dialog (Klartext nur für Anzeige, nie loggen) – EN: for editing in the dialog
    texte: dict[str, list[str]] = field(default_factory=dict, repr=False)   # name/benutzer/notizen je Spalte
    notizen_alle: str = field(default="", repr=False)                        # wie beim Zusammenführen vereint
    adressen_alle: list[str] = field(default_factory=list, repr=False)       # Vereinigung in Reihenfolge
    ordner: list[tuple[str, str, str]] = field(default_factory=list)  # je Spalte: (Eintrags-ID, Ordner, Name)


def vergleich(eintraege: list[Merkmale]) -> Vergleich:
    """Tabelle Feld × Eintrag. Passwörter, Einmalcodes und verborgene Felder erscheinen nur als
    Kennbuchstabe (gleicher Buchstabe = gleicher Wert), nie im Klartext.
    EN: field × entry table; secrets only as letters (same letter = same value)."""
    k = konflikte(eintraege)
    wahl = {x.schluessel for x in k}

    def buchstaben(werte: list[str], wort: str) -> list[str]:
        namen: dict[str, str] = {}
        out = []
        for w in werte:
            if not w:
                out.append("–")
                continue
            if w not in namen:
                namen[w] = chr(ord("A") + len(namen) % 26)
            out.append(f"{wort} {namen[w]}" if len(set(x for x in werte if x)) > 1 else wort)
        return out

    def kurz(t: str, n: int = 160) -> str:
        t = (t or "").strip()
        return (t[:n] + "…" if len(t) > n else t) or "–"

    def kurz_url(u: str) -> str:
        if len(u) <= 60:
            return u
        basis, frage, _rest = u.partition("?")
        if len(basis) > 56:
            basis = basis[:56] + "…"
        return basis + ("?…" if frage else "")

    # Spalte 0 = bleibt; bei den anderen nur zeigen, was dazukommt („+ …“)
    # EN: column 0 = kept; other columns show only what is added ("+ …")
    adressen_werte = ["\n".join(kurz_url(u) for u in eintraege[0].adressen) or "–"]
    bekannt = set(eintraege[0].adressen)
    for m in eintraege[1:]:
        neu = [u for u in m.adressen if u not in bekannt]
        bekannt.update(neu)
        adressen_werte.append("\n".join("+ " + kurz_url(u) for u in neu) if neu
                              else (tr("(gleich)") if m.adressen else "–"))

    z: list[Zeile] = [
        Zeile("name", tr("Name"), [m.name or "–" for m in eintraege], "name" in wahl),
        Zeile("benutzer", tr("Benutzer"), [m.benutzer or "–" for m in eintraege], "benutzer" in wahl),
        Zeile("passwort", tr("Passwort"), buchstaben([m.passwort for m in eintraege], "••••••"), "passwort" in wahl),
        Zeile("totp", tr("Einmalcode"), buchstaben([m.totp for m in eintraege], tr("vorhanden")), "totp" in wahl),
        Zeile("adressen", tr("Adressen"), adressen_werte),
        Zeile("notizen", tr("Notizen"), [kurz(m.notizen) for m in eintraege], "notizen" in wahl, mit_alle=True),
        Zeile("ordner", tr("Ordner"), [m.ordner_name or ("…" if m.ordner else "–") for m in eintraege], "ordner" in wahl),
        Zeile("favorit", tr("Favorit"), [tr("ja") if m.favorit else "–" for m in eintraege]),
    ]
    feldnamen = list(dict.fromkeys(n for m in eintraege for n, _w, _t in m.felder))
    for n in feldnamen:
        roh = [next((w for fn, w, _t in m.felder if fn == n and w), "") for m in eintraege]
        verborgen = any(t == 1 for m in eintraege for fn, _w, t in m.felder if fn == n)
        werte = buchstaben(roh, "••••••") if verborgen else [kurz(w, 80) for w in roh]
        z.append(Zeile(f"feld:{n}", tr("Feld „{name}“").format(name=n), werte, f"feld:{n}" in wahl))
    # leere Zeilen weglassen (z. B. kein Einmalcode); „Ordner“ bleibt immer, dort lässt sich einer wählen
    # EN: drop empty rows; keep "folder", one can be chosen there
    z = [x for x in z if x.schluessel == "ordner" or any(w not in ("–", "") for w in x.werte)]
    spalten = [(m.id, m.name or "–", tr("geändert {datum}").format(datum=m.geaendert) if m.geaendert else "")
               for m in eintraege]
    notizen: list[str] = []
    for m in eintraege:
        t = (m.notizen or "").strip()
        if t and not any(t in x for x in notizen):
            notizen.append(t)
    texte = {"name": [m.name for m in eintraege], "benutzer": [m.benutzer for m in eintraege],
             "notizen": [m.notizen or "" for m in eintraege]}
    alle_adressen = list(dict.fromkeys(u for m in eintraege for u in m.adressen))
    return Vergleich(spalten, z, k, texte, "\n\n".join(notizen), alle_adressen,
                     [(m.id, m.ordner, m.ordner_name) for m in eintraege])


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
LESE_PAUSE_S = 0.2          # zwischen zwei Abfragen desselben Stands (siehe _ordner_lesen)
SAMMEL_SYNC = 20            # Sammel-Zusammenführen: nach so vielen Konten frischen Stand holen


class Ziel:
    """Gemeinsame Schnittstelle der Haupttresore, mit Journal für Rückgängig."""
    art = ""
    kann_zusammenfuehren = True
    eintraege_erwartet = False     # True: der Tresor hat sicher aktive Einträge (siehe Schreiber._ordner_lesen)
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

    def zusammenfuehren_viele(self, gruppen: list[list[str]], schritt, fertig: list, uebersprungen: list[int]) -> None:
        """Eindeutige Dubletten gesammelt zusammenführen; gruppen = je Konto [bleibt, weg, …].
        Füllt fertig (Aktionen) und uebersprungen (Nummern) – auch wenn unterwegs etwas scheitert.
        EN: merge unambiguous duplicates in bulk; both lists are filled even if it fails halfway."""
        for nr, g in enumerate(gruppen):
            schritt()
            try:
                fertig.append(self.zusammenfuehren(g[0], g[1:], nur_ohne_konflikt=True))
            except VonHandNoetig:
                uebersprungen.append(nr)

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

    def zusammenfuehren_pruefen(self, behalten_id: str, weg_ids: list[str]) -> Vergleich:
        raise NotImplementedError

    def ordner_zuordnen(self, zuordnung: dict[str, str], pruefen=None) -> Aktion:
        """Einträge in Ordner verschieben (Pfad mit „/“, fehlende Ordner werden angelegt).
        pruefen(): wird zwischen den Einträgen aufgerufen (Abbruch).
        EN: move entries into folders ("/" path; missing folders are created)."""
        raise BwFehler(tr("Ordner gibt es nur bei Bitwarden und KeePass"))

    def leere_ordner(self) -> list[tuple[str, str]]:
        """(ID, Pfad) aller leeren Ordner, frisch gelesen. Leer = keine Einträge (auch nicht im Papierkorb)
        und höchstens Unterordner, die selbst leer sind.
        EN: freshly read empty folders: no entries (nor trashed ones), only empty subfolders."""
        raise BwFehler(tr("Ordner gibt es nur bei Bitwarden und KeePass"))

    def leere_ordner_loeschen(self, ids: list[str], pruefen=None) -> Aktion:
        """Löscht die angegebenen Ordner, aber nur die, die jetzt noch leer sind.
        EN: deletes the given folders, but only those still empty right now."""
        raise BwFehler(tr("Ordner gibt es nur bei Bitwarden und KeePass"))

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str], wahl: dict[str, str] | None = None,
                        nur_ohne_konflikt: bool = False) -> Aktion:
        raise NotImplementedError


def ziel_fuer(client) -> Ziel:
    from tresorwart.keepass import KeePassClient
    from tresorwart.lokaler_tresor import LokalClient, LokalZiel
    if isinstance(client, KeePassClient):
        return KeePassZiel(client)
    if isinstance(client, LokalClient):
        return LokalZiel(client)
    return Schreiber(client)


def _leere(pfade: dict[str, str], belegt: set[str]) -> list[tuple[str, str]]:
    """Leere Ordner aus ID → Pfad und den direkt belegten IDs; ein Elternordner ist nur leer, wenn es
    alle Unterordner auch sind. EN: a parent is empty only if all its subfolders are."""
    voll = [pfade[i] for i in belegt if i in pfade]
    return sorted(((i, n) for i, n in pfade.items()
                   if i not in belegt and not any(v.startswith(n + "/") for v in voll)),
                  key=lambda x: x[1].casefold())


def _leer_text(n: int, uebersprungen: int) -> str:
    text = ntr("{n} leerer Ordner gelöscht", "{n} leere Ordner gelöscht", n).format(n=n)
    if uebersprungen:
        text += " · " + ntr("{n} übersprungen (nicht mehr leer)", "{n} übersprungen (nicht mehr leer)",
                            uebersprungen).format(n=uebersprungen)
    return text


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
        self._sammeln = False

    # --------------------------------------------------------------- Grundlagen
    # bw serve liefert nach einem Schreibzugriff bis zum nächsten Sync den alten Stand aus dem
    # lokalen Zwischenspeicher – daher nach jedem Schreiben synchronisieren. Scheitert nur der
    # Sync, gilt das Schreiben trotzdem (es steht im Journal); vor dem nächsten Zugriff wird nachgeholt.
    def _vor(self) -> None:
        if self._sync_noetig and not self._sammeln:
            self.bw._anfrage("POST", "/sync", zeit=60)
            self._sync_noetig = False

    def zusammenfuehren_viele(self, gruppen, schritt, fertig, uebersprungen) -> None:
        """Nicht nach jedem Schreiben synchronisieren (jeder Sync liest den ganzen Tresor neu), sondern vorab,
        alle SAMMEL_SYNC Gruppen und am Ende. Geht nur, weil kein Eintrag in zwei Gruppen steckt. Der Sync
        vorab ist Pflicht: Löschen prüft keinen Stand, ein anderswo eben geändertes Passwort käme sonst in
        den Papierkorb. Scheitert er, wird nichts (weiter) angefasst.
        EN: sync up front, every SAMMEL_SYNC groups and at the end instead of after each write. The first sync
        is mandatory: DELETE does not check revisions, so a password just changed elsewhere could be trashed."""
        ids = [i for g in gruppen for i in g]
        zaehler = 0

        def schritt_frisch():
            nonlocal zaehler
            schritt()
            if zaehler % SAMMEL_SYNC == 0:
                self.bw._anfrage("POST", "/sync", zeit=60)
                self._sync_noetig = False
            zaehler += 1
        self._sammeln = len(set(ids)) == len(ids)
        try:
            super().zusammenfuehren_viele(gruppen, schritt_frisch, fertig, uebersprungen)
        finally:
            self._sammeln = False
            try:
                self._vor()
            except Exception:  # noqa: BLE001 – wird vor dem nächsten Zugriff nachgeholt
                pass

    def _schreiben(self, methode: str, pfad: str, koerper: dict | None = None, sync: bool = True) -> dict:
        try:
            r = self.bw._anfrage(methode, pfad, koerper)
        except BwFehler as e:
            if any(t in str(e).lower() for t in _VERALTET):
                raise BwFehler(tr("Eintrag wurde inzwischen anderswo geändert – nichts verändert")) from e
            raise
        if not sync or self._sammeln:
            self._sync_noetig = True
            return r if isinstance(r, dict) else {}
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

    def _ordner_namen(self) -> dict[str, str]:
        try:
            liste = self.bw._anfrage("GET", "/list/object/folders").get("data") or []
        except BwFehler:
            return {}
        return {f.get("id"): f.get("name") or "" for f in liste if isinstance(f, dict) and f.get("id")}

    def _dubletten_holen(self, behalten_id: str, weg_ids: list[str]) -> list[dict]:
        if not weg_ids or behalten_id in weg_ids:
            raise BwFehler(tr("Nichts zusammenzuführen"))
        self._vor()
        alle = [self._hole(i) for i in [behalten_id, *weg_ids]]
        try:
            for d in alle:
                _geteilt_pruefen(d)
                if d.get("deletedDate"):
                    raise VonHandNoetig(tr("„{name}“ liegt schon im Papierkorb – bitte neu einlesen").format(
                        name=d.get("name")))
            for d in alle[1:]:
                if (d.get("login") or {}).get("fido2Credentials") or d.get("attachments"):
                    raise VonHandNoetig(tr("„{name}“ hat einen Passkey oder Anhang – bitte von Hand "
                                           "zusammenführen").format(name=d.get("name")))
        except BwFehler:
            for d in alle:
                _vergessen(d)
            raise
        return alle

    @staticmethod
    def _merkmale(d: dict, ordner: dict[str, str]) -> Merkmale:
        login = d.get("login") or {}
        datum = (login.get("passwordRevisionDate") or d.get("creationDate") or "")[:10]
        if len(datum) == 10:
            datum = f"{datum[8:10]}.{datum[5:7]}.{datum[0:4]}"
        return Merkmale(d.get("id") or "", (d.get("name") or "").strip(), login.get("password") or "",
                        login.get("totp") or "", d.get("notes") or "",
                        [(f.get("name") or "", f.get("value") or "", int(f.get("type") or 0))
                         for f in d.get("fields") or [] if f.get("type") != 3 and f.get("name") != FELD_DUBLETTE
                         and not (f.get("name") or "").startswith(FELD_TOTP_DUBLETTE)],
                        d.get("folderId") or "", ordner.get(d.get("folderId") or "", ""), datum,
                        login.get("username") or "",
                        [u.get("uri") for u in login.get("uris") or [] if u and u.get("uri")],
                        bool(d.get("favorite")))

    def zusammenfuehren_pruefen(self, behalten_id: str, weg_ids: list[str]) -> Vergleich:
        """Vergleichstabelle der Dubletten (für die Auswahl vor dem Zusammenführen)."""
        alle = self._dubletten_holen(behalten_id, weg_ids)
        try:
            ordner = self._ordner_namen()
            return vergleich([self._merkmale(d, ordner) for d in alle])
        finally:
            for d in alle:
                _vergessen(d)

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str], wahl: dict[str, str] | None = None,
                        nur_ohne_konflikt: bool = False) -> Aktion:
        """Dubletten zusammenführen. Adressen (mit Abgleich-Regeln), Notizen und eigene Felder werden
        vereint; wo sich Werte unterscheiden, gilt `wahl` (Konflikt.schluessel → Eintrags-ID bzw.
        „alle“ bei Notizen). Nicht gewählte Passwörter/Einmalcodes bleiben als verborgene Felder
        erhalten. Ordner/Favorit/Nachfrage werden übernommen. Die übrigen Einträge → Papierkorb.
        nur_ohne_konflikt: bei jeder Abweichung nichts tun (VonHandNoetig) – fürs Sammeln.
        EN: merge duplicates; differing values follow `wahl`; unchosen passwords/one-time codes stay as
        hidden fields; with nur_ohne_konflikt any difference aborts (VonHandNoetig) – for bulk."""
        alle = self._dubletten_holen(behalten_id, weg_ids)
        haupt, andere = alle[0], alle[1:]
        nach_id = {d.get("id"): d for d in alle}
        w = dict(wahl or {})
        try:
            if nur_ohne_konflikt and konflikte([self._merkmale(d, {}) for d in alle]):
                raise VonHandNoetig(tr("„{name}“: Felder unterscheiden sich – bitte einzeln zusammenführen").format(
                    name=haupt.get("name")))
        except BwFehler:
            for d in alle:
                _vergessen(d)
            raise

        def gewaehlt(k: str) -> dict | None:
            return nach_id.get(w.get(k))

        vorher = [copy.deepcopy(d) for d in alle]
        login = haupt.setdefault("login", {})
        if (q := gewaehlt("name")) is not None:
            haupt["name"] = q.get("name")
        if (q := gewaehlt("benutzer")) is not None and (q.get("login") or {}).get("username"):
            login["username"] = q["login"]["username"]
        elif not login.get("username"):
            login["username"] = next(((a.get("login") or {}).get("username") for a in andere
                                      if (a.get("login") or {}).get("username")), None)
        alt_pw = login.get("password")
        if (q := gewaehlt("passwort")) is not None and (q.get("login") or {}).get("password"):
            login["password"] = q["login"]["password"]
        elif not login.get("password"):
            login["password"] = next(((a.get("login") or {}).get("password") for a in andere
                                      if (a.get("login") or {}).get("password")), None)
        # Adressen samt Abgleich-Regeln (match) vereinen – EN: unite addresses incl. match rules
        haupt_uris = [dict(u) for u in login.get("uris") or [] if u and u.get("uri")]
        gesehen_uri = {u["uri"] for u in haupt_uris}
        for a in andere:
            for u in (a.get("login") or {}).get("uris") or []:
                if u and u.get("uri") and u["uri"] not in gesehen_uri:
                    gesehen_uri.add(u["uri"])
                    haupt_uris.append({"match": u.get("match"), "uri": u["uri"]})
        login["uris"] = haupt_uris
        # Einmalcode: gewählter, sonst eigener, sonst der erste vorhandene
        alt_totp = login.get("totp")
        if (q := gewaehlt("totp")) is not None:
            login["totp"] = (q.get("login") or {}).get("totp")
        elif not login.get("totp"):
            login["totp"] = next(((a.get("login") or {}).get("totp") for a in andere
                                  if (a.get("login") or {}).get("totp")), None)
        # Notizen: gewählte allein oder alle (ohne Wiederholung)
        if w.get("notizen") and w["notizen"] != "alle" and (q := gewaehlt("notizen")) is not None:
            haupt["notes"] = q.get("notes")
        else:
            notizen: list[str] = []
            for d in alle:
                n = (d.get("notes") or "").strip()
                if n and not any(n in x for x in notizen):
                    notizen.append(n)
            haupt["notes"] = "\n\n".join(notizen) or None
        # eigene Felder vereinen; bei gewählten Konflikten nur den gewählten Wert behalten
        felder = [dict(f) for f in haupt.get("fields") or []]
        paare = {(f.get("name"), f.get("value")) for f in felder}
        for a in andere:
            for f in a.get("fields") or []:
                if f.get("type") != 3 and (f.get("name"), f.get("value")) not in paare:   # 3 = verknüpft
                    paare.add((f.get("name"), f.get("value")))
                    felder.append(dict(f))
        def erster(d: dict, name: str):
            return next((f.get("value") for f in d.get("fields") or [] if f.get("name") == name
                         and f.get("type") != 3 and f.get("value")), None)

        for k, i in w.items():
            if not k.startswith("feld:") or i not in nach_id:
                continue
            name = k[5:]
            wert = erster(nach_id[i], name)
            if wert is None:
                continue
            # nur die im Dialog angebotenen Werte stehen zur Wahl; weitere gleichnamige Felder bleiben,
            # verborgene Verlierer bleiben als „<Name> (Dublette)“ erhalten
            # EN: only offered values compete; other same-named fields stay; hidden losers are kept
            angeboten = {erster(d, name) for d in alle} - {None, wert}
            erster_treffer = True
            neu = []
            for f in felder:
                if f.get("name") != name:
                    neu.append(f)
                elif f.get("value") == wert:
                    if erster_treffer:
                        neu.append(f)
                        erster_treffer = False
                elif f.get("value") in angeboten:
                    if f.get("type") == 1:
                        neu.append({**f, "name": f"{name} (Dublette)"})
                else:
                    neu.append(f)
            felder = neu
        # nicht gewählte Passwörter und Einmalcodes als verborgene Felder erhalten
        gesehen = {login.get("password")} | {f.get("value") for f in felder if f.get("type") == 1}
        for pw in [alt_pw, *[(a.get("login") or {}).get("password") for a in andere]]:
            if pw and pw not in gesehen:
                gesehen.add(pw)
                felder.append({"name": FELD_DUBLETTE, "value": pw, "type": 1, "linkedId": None})
        for t in [alt_totp, *[(a.get("login") or {}).get("totp") for a in andere]]:
            if t and t != login.get("totp") and t not in gesehen:
                gesehen.add(t)
                felder.append({"name": FELD_TOTP_DUBLETTE, "value": t, "type": 1, "linkedId": None})
        haupt["fields"] = felder
        # Ordner, Favorit, Nachfrage beim Anzeigen
        if (q := gewaehlt("ordner")) is not None:
            haupt["folderId"] = q.get("folderId")
        elif not haupt.get("folderId"):
            haupt["folderId"] = next((a.get("folderId") for a in andere if a.get("folderId")), None)
        if any(a.get("favorite") for a in andere):
            haupt["favorite"] = True
        haupt["reprompt"] = max(int(d.get("reprompt") or 0) for d in alle)
        # im Dialog bearbeitet – EN: edited in the dialog
        if (t := w.get("name_text")) and isinstance(t, str) and t.strip():
            haupt["name"] = t.strip()
        if isinstance(w.get("benutzer_text"), str):
            login["username"] = w["benutzer_text"] if w["benutzer_text"].strip() else None
        if isinstance(w.get("notizen_text"), str):
            haupt["notes"] = w["notizen_text"].strip() or None
        if isinstance(w.get("adressen_weg"), (list, tuple)):
            weg = set(w["adressen_weg"])                      # nur ausdrücklich abgewählte entfernen
            login["uris"] = [u for u in login["uris"] if u.get("uri") not in weg]
        neue_ordner: list[str] = []
        try:
            try:
                if isinstance(w.get("ordner_text"), str):          # im Dialog gewählter Pfad, leer = ohne Ordner
                    if w["ordner_text"].strip("/ "):
                        liste = self.bw._anfrage("GET", "/list/object/folders").get("data")
                        if not isinstance(liste, list):
                            raise BwFehler(tr("Unerwartete Antwort von bw"))
                        namen = [(f.get("name") or "", f["id"]) for f in liste if isinstance(f, dict) and f.get("id")]
                        haupt["folderId"] = self._ordner_finden(
                            w["ordner_text"], {n.casefold(): i for n, i in namen}, {n.casefold(): n for n, _ in namen},
                            neue_ordner)
                    else:
                        haupt["folderId"] = None
                r = self._schreiben("PUT", f"/object/item/{behalten_id}", haupt)
            except BaseException:
                for v in vorher:
                    v.clear()
                raise
            finally:
                for d in alle:
                    _vergessen(d)
                felder.clear()
                gesehen.clear()
        except BaseException:
            self._neue_ordner_loeschen(neue_ordner)     # erst nachdem oben alles Geheime verworfen ist
            raise
        rev = r.get("revisionDate")
        _vergessen(r)
        # ab hier hat sich der Tresor verändert: sofort ins Journal, auch wenn das Löschen scheitert
        n = len(weg_ids)
        text = ntr("„{name}“ mit {n} Dublette zusammengeführt", "„{name}“ mit {n} Dublette(n) zusammengeführt",
                   n).format(name=haupt.get("name"), n=n)
        a = self._merken(Aktion("zusammengefuehrt", text, vorher=vorher, revision={behalten_id: rev},
                                neue_ordner=neue_ordner))
        for i in weg_ids:
            a.geloescht.append(i)        # vorher: geht nur die Antwort verloren, holt Rückgängig ihn trotzdem zurück
            self._schreiben("DELETE", f"/object/item/{i}")
        return a

    def _ordner_finden(self, pfad: str, ids: dict[str, str], echt: dict[str, str], neue: list[str],
                       vorher=lambda: None) -> str:
        """Ordner-ID zum Pfad; Fehlendes wird angelegt und in `neue` vermerkt. ids/echt: Name in
        Kleinschreibung → ID bzw. echte Schreibweise. vorher(): vor dem ersten Anlegen.
        EN: folder ID for a path; missing folders are created and noted in `neue`."""
        if pfad.casefold() in ids:                  # gibt es genau so (auch „Banken / Online“)
            return ids[pfad.casefold()]
        # Bitwarden zeigt „A/B“ nur unter „A“ an, wenn es „A“ auch gibt
        # EN: Bitwarden nests "A/B" under "A" only if "A" exists too
        teile = [t.strip() for t in pfad.split("/") if t.strip()]
        for k in range(1, len(teile) + 1):
            # Präfix in der Schreibweise des vorhandenen Ordners, sonst verschachtelt Bitwarden nicht
            # EN: prefix spelled like the existing folder, otherwise Bitwarden doesn't nest it
            name = "/".join(teile[:k])
            name = echt.get(name.casefold(), name)
            if name.count("/") == k - 1:
                teile[:k] = name.split("/")
            if name.casefold() not in ids:
                vorher()
                r = self._schreiben("POST", "/object/folder", {"name": name}, sync=False)
                if not r.get("id"):
                    raise BwFehler(tr("Ordner „{name}“ ließ sich nicht anlegen").format(name=name))
                ids[name.casefold()] = r["id"]
                echt[name.casefold()] = name
                neue.append(r["id"])
        return ids["/".join(teile).casefold()]

    def _neue_ordner_loeschen(self, neue: list[str]) -> None:
        """Von uns angelegte Ordner wieder löschen, aber nur leere: Bitwarden würde den Inhalt sonst
        stillschweigend „ohne Ordner“ stellen. EN: delete folders we created, only if empty."""
        if not neue:
            return
        try:
            pfade, belegt = self._ordner_lesen()
            for f in reversed(neue):
                name = pfade.get(f)
                if name and f not in belegt and not any(n.startswith(name + "/") for n in pfade.values()):
                    self._schreiben("DELETE", f"/object/folder/{f}", sync=False)
                    del pfade[f]
        except Exception:  # noqa: BLE001 – nie den eigentlichen Fehler verdecken
            pass                           # dann bleibt ein leerer Ordner übrig – EN: an empty folder remains

    def ordner_zuordnen(self, zuordnung: dict[str, str], pruefen=None) -> Aktion:
        if not zuordnung:
            raise BwFehler(tr("Nichts zu verschieben"))
        from tresorwart.ordner import ist_import_ordner
        self._vor()
        liste = self.bw._anfrage("GET", "/list/object/folders").get("data") or []
        name_von = {f.get("id"): f.get("name") or "" for f in liste if isinstance(f, dict) and f.get("id")}
        ids = {n.casefold(): i for i, n in name_von.items()}      # Groß-/Kleinschreibung egal
        echt = {n.casefold(): n for n in name_von.values()}       # vorhandene Schreibweise übernehmen
        a = Aktion("ordner", "")
        uebersprungen = 0
        gemerkt = []

        def merken():
            if not gemerkt:
                gemerkt.append(self._merken(a))

        def ordner_id(pfad: str) -> str:
            return self._ordner_finden(pfad, ids, echt, a.neue_ordner, merken)

        try:
            for item_id, pfad in zuordnung.items():
                if pruefen is not None:
                    pruefen()
                if not pfad.strip("/ "):
                    uebersprungen += 1
                    continue
                d = self._hole(item_id)
                try:
                    alt = d.get("folderId")
                    # nur Einträge ohne Ordner oder in einem Import-Ordner; geteilte nie
                    # EN: only entries without a folder or in an import folder; never shared ones
                    if d.get("organizationId") or d.get("deletedDate") or (
                            alt and not (alt in name_von and ist_import_ordner(name_von[alt]))):
                        uebersprungen += 1
                        continue
                    ziel_id = ordner_id(pfad)
                    if alt == ziel_id:
                        continue
                    d["folderId"] = ziel_id
                    merken()
                    r = self._schreiben("PUT", f"/object/item/{item_id}", d, sync=False)
                finally:
                    _vergessen(d)
                a.ordner_vorher[item_id] = alt
                a.revision[item_id] = r.get("revisionDate")
                _vergessen(r)
                n = len(a.ordner_vorher)            # gleich mitführen: gilt auch nach einem Abbruch
                a.text = ntr("{n} Eintrag in Ordner verschoben", "{n} Einträge in Ordner verschoben", n).format(n=n)
        finally:
            if self._sync_noetig:
                try:
                    self.bw._anfrage("POST", "/sync", zeit=60)
                    self._sync_noetig = False
                except Exception:  # noqa: BLE001
                    pass
        n = len(a.ordner_vorher)
        a.text = ntr("{n} Eintrag in Ordner verschoben", "{n} Einträge in Ordner verschoben", n).format(n=n)
        if uebersprungen:
            a.text += " · " + ntr("{n} übersprungen (hat schon einen Ordner oder ist geteilt)",
                                  "{n} übersprungen (haben schon einen Ordner oder sind geteilt)",
                                  uebersprungen).format(n=uebersprungen)
        merken()
        return a

    def _ordner_lesen(self) -> tuple[dict[str, str], set[str]]:
        """Nach einem Sync: (ID → Name, IDs mit Einträgen). Papierkorb und Archiv zählen mit – ein
        wiederhergestellter Eintrag soll seinen Ordner noch vorfinden. bw liefert beide nur auf Nachfrage
        (Archiv nur, wenn das Konto archivieren darf).
        Direkt nach dem Sync liefert bw kurz leere Listen, dann sähe jeder Ordner leer aus: erst glauben,
        wenn zwei Abfragen nacheinander gleich sind (ganz ohne Einträge: fünf).
        EN: after a sync; trashed and archived entries count. bw lists both only on request
        (archived ones only if the account may archive). Right after the sync bw briefly returns empty
        lists, which would make every folder look empty: trust only repeated identical answers."""
        self.bw._anfrage("POST", "/sync", zeit=60)
        self._sync_noetig = False
        vorher, gleich = None, 0
        for versuch in range(15):
            if versuch:
                time.sleep(LESE_PAUSE_S)
            stand = self._ordner_lesen_einmal()
            gleich = gleich + 1 if stand == vorher else 1
            vorher = stand
            if not stand[2] and self.eintraege_erwartet:
                continue                        # die App zeigt Einträge, bw (noch) keine: nie „alles leer“ glauben
            if gleich >= (2 if stand[2] else 5):
                return stand[0], stand[1]
        raise BwFehler(tr("Der Tresor ändert sich gerade – bitte gleich noch einmal"))

    def _ordner_lesen_einmal(self) -> tuple[dict[str, str], set[str], int]:
        """Wie _ordner_lesen, dazu die Anzahl aktiver Einträge."""

        def liste(pfad):
            d = self.bw._anfrage("GET", pfad).get("data")
            if not isinstance(d, list):              # nie aus einer kaputten Antwort „leer“ schließen
                raise BwFehler(tr("Unerwartete Antwort von bw"))
            return d
        pfade = {f["id"]: f.get("name") or "" for f in liste("/list/object/folders")
                 if isinstance(f, dict) and f.get("id")}
        belegt, aktiv = set(), 0
        for frage in ("", "?trash=true", "?archived=true", "?trash=true&archived=true"):
            for it in liste("/list/object/items" + frage):
                aktiv += not frage
                if it.get("folderId"):
                    belegt.add(it["folderId"])
                _vergessen(it)
        return pfade, belegt, aktiv

    def leere_ordner(self) -> list[tuple[str, str]]:
        return _leere(*self._ordner_lesen())

    def leere_ordner_loeschen(self, ids: list[str], pruefen=None) -> Aktion:
        pfade, belegt = self._ordner_lesen()
        leer = dict(_leere(pfade, belegt))
        a = Aktion("ordner_leer", "")
        uebersprungen = 0
        try:
            # tiefste zuerst; ein Ordner mit verbliebenem Unterordner bleibt, sonst zerfällt die Verschachtelung
            # EN: deepest first; a folder that still has a subfolder stays, or nesting would break
            for i in sorted(dict.fromkeys(ids), key=lambda x: -pfade.get(x, "").count("/")):
                if pruefen is not None:
                    pruefen()
                name = pfade.get(i, "")
                if i not in leer or any(n.startswith(name + "/") for n in pfade.values()):
                    uebersprungen += 1
                    continue
                fehler = None
                try:
                    self._schreiben("DELETE", f"/object/folder/{i}", sync=False)
                except Exception as e:  # noqa: BLE001 – vielleicht ging nur die Antwort verloren: nachsehen
                    if self._ordner_noch_da(i):
                        raise
                    fehler = e
                del pfade[i]
                a.ordner_weg.append((i, name, name in pfade.values()))
                a.text = _leer_text(len(a.ordner_weg), 0)
                if len(a.ordner_weg) == 1:
                    self._merken(a)                  # sofort: auch nach einem Abbruch rückgängig machbar
                if fehler is not None:
                    raise fehler
        finally:
            if self._sync_noetig:
                try:
                    self.bw._anfrage("POST", "/sync", zeit=60)
                    self._sync_noetig = False
                except Exception:  # noqa: BLE001 – wird vor dem nächsten Zugriff nachgeholt
                    pass
        if not a.ordner_weg:
            raise BwFehler(tr("Kein Ordner gelöscht – keiner davon ist noch leer"))
        a.text = _leer_text(len(a.ordner_weg), uebersprungen)
        return a

    def _ordner_noch_da(self, ordner_id: str) -> bool:
        """Im Zweifel ja. EN: yes when in doubt."""
        try:
            self.bw._anfrage("POST", "/sync", zeit=60)
            liste = self.bw._anfrage("GET", "/list/object/folders").get("data")
            return not isinstance(liste, list) or any(f.get("id") == ordner_id for f in liste)
        except Exception:  # noqa: BLE001
            return True

    def _ordner_wiederherstellen(self, a: Aktion) -> None:
        """Gelöschte Ordner neu anlegen. Sie bekommen neue IDs – ältere Aktionen im Journal darauf umstellen.
        EN: recreate deleted folders; they get new IDs, so repoint older journal actions."""
        liste = self.bw._anfrage("GET", "/list/object/folders").get("data") or []
        da = {f.get("name"): f["id"] for f in liste if isinstance(f, dict) and f.get("id")}
        try:
            while a.ordner_weg:
                alt, name, doppelt = a.ordner_weg[-1]   # Elternordner zuerst (wurden zuletzt gelöscht)
                # inzwischen neu angelegt? dann den nehmen – außer es gab schon vorher zwei gleichnamige
                # EN: reuse one created since, unless there were two of that name all along
                neu = (None if doppelt else da.get(name)) or self._schreiben("POST", "/object/folder", {"name": name}, sync=False).get("id")
                if not neu:
                    raise BwFehler(tr("Ordner „{name}“ ließ sich nicht anlegen").format(name=name))
                with self._sperre:
                    for x in self._journal:
                        x.ordner_vorher = {i: neu if o == alt else o for i, o in x.ordner_vorher.items()}
                        x.neue_ordner = [neu if o == alt else o for o in x.neue_ordner]
                        for v in x.vorher:
                            if v.get("folderId") == alt:
                                v["folderId"] = neu
                a.ordner_weg.pop()                   # bei einem Fehler macht ein zweiter Versuch hier weiter
        finally:
            if self._sync_noetig:
                try:
                    self.bw._anfrage("POST", "/sync", zeit=60)
                    self._sync_noetig = False
                except Exception:  # noqa: BLE001
                    pass

    def _zuruecknehmen(self, a: Aktion) -> None:
        self._vor()
        # selbst prüfen (Vaultwarden duldet bis zu einer Sekunde Abweichung beim revisionDate)
        try:
            self.bw._anfrage("POST", "/sync", zeit=60)
        except BwFehler as e:
            raise BwFehler(tr("Abgleich mit dem Server fehlgeschlagen – Rückgängig nicht möglich")) from e
        for i, rev in list(a.revision.items()):
            jetzt = self._hole(i)
            neu_rev = jetzt.get("revisionDate")
            # Antwort eines früheren Versuchs verloren gegangen: der Server ist dann schon weiter
            # EN: reply of an earlier attempt got lost: the server already has the restored state
            schon = neu_rev != rev and self._schon_zurueck(a, i, jetzt)
            _vergessen(jetzt)
            if schon:
                self._revision_weitergeben(a, i, neu_rev)
                a.revision.pop(i)
                a.ordner_vorher.pop(i, None)
                if a.art == "neu":
                    return
            elif neu_rev != rev:
                raise BwFehler(tr("Eintrag wurde inzwischen anderswo geändert – Rückgängig nicht möglich"))
        if a.art == "ordner_leer":
            self._ordner_wiederherstellen(a)
            return
        if a.art == "ordner":
            # Erledigtes gleich streichen: nach einem Fehler macht ein zweiter Versuch beim Rest weiter
            # EN: drop finished steps at once, so a second attempt resumes with the rest
            for i, alt in list(a.ordner_vorher.items()):
                d = self._hole(i)
                try:
                    d["folderId"] = alt
                    r = self._schreiben("PUT", f"/object/item/{i}", {**d, "revisionDate": a.revision[i]}, sync=False)
                finally:
                    _vergessen(d)
                self._revision_weitergeben(a, i, r.get("revisionDate"))
                a.ordner_vorher.pop(i, None)
                a.revision.pop(i, None)
                _vergessen(r)
            self._neue_ordner_loeschen(a.neue_ordner)
            try:
                self.bw._anfrage("POST", "/sync", zeit=60)
                self._sync_noetig = False
            except Exception:  # noqa: BLE001 – zurückgenommen ist es schon; Sync wird nachgeholt
                self._sync_noetig = True
            return
        if a.art == "neu" and a.neu_id:
            self._schreiben("DELETE", f"/object/item/{a.neu_id}")
            return
        # zuerst alles aus dem Papierkorb, erst dann den zusammengeführten Eintrag zurücksetzen: bricht es
        # dazwischen ab, ist nichts nur noch im Papierkorb – EN: restore from trash first, then revert
        for i in list(a.geloescht):
            try:
                da = self._hole(i)
                im_papierkorb = bool(da.get("deletedDate"))
                _vergessen(da)
            except BwFehler:
                im_papierkorb = True
            if im_papierkorb:
                self._schreiben("POST", f"/restore/item/{i}")
            a.geloescht.remove(i)
            try:
                jetzt = self._hole(i)
            except BwFehler:          # nur für die Buchführung älterer Aktionen
                continue
            self._revision_weitergeben(a, i, jetzt.get("revisionDate"))
            _vergessen(jetzt)
        for alt in a.vorher:
            i = alt.get("id")
            if i in a.revision:
                # mit dem Stand nach unserem Schreiben – hat jemand anderes geändert, lehnt der Server ab
                r = self._schreiben("PUT", f"/object/item/{i}", {**alt, "revisionDate": a.revision[i]})
                self._revision_weitergeben(a, i, r.get("revisionDate"))
                a.revision.pop(i, None)
                _vergessen(r)
        self._neue_ordner_loeschen(a.neue_ordner)

    @staticmethod
    def _schon_zurueck(a: Aktion, i: str, jetzt: dict) -> bool:
        if a.art == "neu":
            return bool(jetzt.get("deletedDate"))
        if jetzt.get("deletedDate"):
            return False
        if a.art == "ordner":
            return i in a.ordner_vorher and (jetzt.get("folderId") or None) == (a.ordner_vorher[i] or None)

        def norm(x):                       # der Server macht aus [] und "" gern null
            if isinstance(x, dict):
                return {k: n for k, v in x.items() if (n := norm(v)) and k not in ("passwordRevisionDate",)}
            return [norm(v) for v in x] if isinstance(x, list) else x or None
        alt = next((v for v in a.vorher if v.get("id") == i), None)
        return alt is not None and all(norm(jetzt.get(k)) == norm(alt.get(k)) for k in (
            "name", "notes", "folderId", "favorite", "reprompt", "fields", "login"))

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
        for u in uris:
            if not u or u in vorhanden:
                continue
            if not e.url:
                e.url = u
            else:
                belegt = e.custom_properties or {}
                name, n = "KP2A_URL", 0
                while name in belegt:            # erster freier Name, nie einen belegten überschreiben
                    n += 1
                    name = f"KP2A_URL_{n}"
                e.set_custom_property(name, u)
            vorhanden.append(u)

    # --------------------------------------------------------------- Aktionen
    def uebernehmen(self, u: Uebernahme) -> Aktion:
        def arbeit(kp):
            from tresorwart.keepass import otp_fuer_keepass
            # Übersetzer: Name eines neuen Tresor-Eintrags ohne Namen, Adresse und Benutzer
            name = u.name or (u.uris[0] if u.uris else u.benutzer) or tr("Übernommen")
            e = kp.add_entry(kp.root_group, name, u.benutzer or "", u.passwort or "",
                             notes=u.notizen or None, otp=otp_fuer_keepass(u.totp, name), force_creation=True)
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
            from tresorwart.keepass import hat_verweis
            if hat_verweis(e):
                raise VonHandNoetig(tr("„{name}“ verweist auf einen anderen Eintrag – bitte das Passwort dort "
                                       "ändern").format(name=e.title))
            _erwartet_pruefen(e.password, erwartet_sha1)
            if e.password == neues_pw:
                raise BwFehler(tr("Passwort ist schon gleich"))
            e.save_history()
            e.password = neues_pw
            e.touch(modify=True)
            self._url_setzen(e, zusatz_uris or [])
            return Aktion("ersetzt", tr("Passwort von „{name}“ ersetzt").format(name=e.title))
        return self._ausfuehren(arbeit)

    _SONDER = ("KP2A_URL", "URL_", "KPEX_PASSKEY", FELD_DUBLETTE, FELD_TOTP_DUBLETTE)

    @staticmethod
    def _otp(e) -> tuple[str, frozenset[str]]:
        """(Einmalcode, eigene Felder, in denen er steckt)"""
        from tresorwart.keepass import einmalcode
        code, felder = einmalcode(e.otp, e.custom_properties or {})
        return code or "", felder

    def _kp_dubletten(self, kp, behalten_id: str, weg_ids: list[str]) -> list:
        if not weg_ids or behalten_id in weg_ids:
            raise BwFehler(tr("Nichts zusammenzuführen"))
        alle = [self._eintrag(kp, i) for i in [behalten_id, *weg_ids]]
        from tresorwart.keepass import _gruppe_oder_none, _im_papierkorb, hat_verweis
        papierkorb = _gruppe_oder_none(kp, "recyclebin_group")
        for e in alle:
            if _im_papierkorb(e, papierkorb):          # auch in einer gelöschten Gruppe
                raise VonHandNoetig(tr("„{name}“ liegt schon im Papierkorb – bitte neu einlesen").format(name=e.title))
            if hat_verweis(e):
                raise VonHandNoetig(tr("„{name}“ verweist auf einen anderen Eintrag – bitte von Hand "
                                       "zusammenführen").format(name=e.title))
        for e in alle[1:]:
            if e.attachments or any(k.startswith("KPEX_PASSKEY") for k in e.custom_properties or {}):
                raise VonHandNoetig(tr("„{name}“ hat einen Passkey oder Anhang – bitte von Hand zusammenführen").format(
                    name=e.title))
        return alle

    def _kp_merkmale(self, e) -> Merkmale:
        eigene = e.custom_properties or {}
        pfad = "/".join(x for x in (e.group.path if e.group is not None else []) if x)
        d = e.mtime
        code, otp_felder = self._otp(e)
        return Merkmale(str(e.uuid), (e.title or "").strip(), e.password or "",
                        "|".join(totp_werte(code)) if code else "", e.notes or "",
                        [(k, v or "", 1 if e.is_custom_property_protected(k) else 0) for k, v in eigene.items()
                         if not k.startswith(self._SONDER) and k not in otp_felder],
                        pfad, pfad, d.strftime("%d.%m.%Y") if d else "", e.username or "",
                        ([e.url] if e.url else []) + [v for k, v in eigene.items()
                                                      if k.startswith(("KP2A_URL", "URL_")) and v])

    def zusammenfuehren_pruefen(self, behalten_id: str, weg_ids: list[str]) -> Vergleich:
        kp, _vorher = self._vorbereiten()
        return vergleich([self._kp_merkmale(e) for e in self._kp_dubletten(kp, behalten_id, weg_ids)])

    def zusammenfuehren(self, behalten_id: str, weg_ids: list[str], wahl: dict[str, str] | None = None,
                        nur_ohne_konflikt: bool = False) -> Aktion:
        if nur_ohne_konflikt and self.zusammenfuehren_pruefen(behalten_id, weg_ids).konflikte:
            raise VonHandNoetig(tr("Felder unterscheiden sich – bitte einzeln zusammenführen"))
        w = dict(wahl or {})

        def arbeit(kp):
            from pykeepass.exceptions import UnableToSendToRecycleBin
            from tresorwart.keepass import _OTP_EINSTELLUNGEN, otp_fuer_keepass
            alle = self._kp_dubletten(kp, behalten_id, weg_ids)
            haupt, andere = alle[0], alle[1:]
            nach_id = {str(e.uuid): e for e in alle}
            an = kp.tree.find("Meta/RecycleBinEnabled")
            if an is not None and (an.text or "").strip().lower() == "false":
                raise BwFehler(tr("KeePass-Papierkorb ist ausgeschaltet – bitte von Hand zusammenführen"))

            def gewaehlt(k):
                return nach_id.get(w.get(k))

            haupt.save_history()
            if (q := gewaehlt("name")) is not None and q.title:
                haupt.title = q.title
            if (q := gewaehlt("benutzer")) is not None and q.username:
                haupt.username = q.username
            elif not haupt.username and any(a.username for a in andere):
                haupt.username = next(a.username for a in andere if a.username)
            alt_pw = haupt.password
            otps = {str(e.uuid): self._otp(e) for e in alle}
            alt_otp, haupt_felder = otps[str(haupt.uuid)]
            if (q := gewaehlt("passwort")) is not None and q.password:
                haupt.password = q.password
            elif not haupt.password and any(a.password for a in andere):
                haupt.password = next(a.password for a in andere if a.password)
            if (q := gewaehlt("totp")) is not None and otps[str(q.uuid)][0]:
                neu_otp = otps[str(q.uuid)][0]
            else:
                neu_otp = alt_otp or next((otps[str(a.uuid)][0] for a in andere if otps[str(a.uuid)][0]), "")
            if neu_otp and not (alt_otp and totp_werte(neu_otp) == totp_werte(alt_otp)):
                for k in haupt_felder:             # sonst gäbe es zwei verschiedene Codes im Eintrag
                    haupt.delete_custom_property(k)
                haupt.otp = otp_fuer_keepass(neu_otp, haupt.title or "")
            if w.get("notizen") and w["notizen"] != "alle" and (q := gewaehlt("notizen")) is not None:
                haupt.notes = q.notes or ""
            else:
                notizen: list[str] = []
                for e in alle:
                    n = (e.notes or "").strip()
                    if n and not any(n in x for x in notizen):
                        notizen.append(n)
                if notizen or haupt.notes:
                    haupt.notes = "\n\n".join(notizen)

            def frei(name: str) -> str:
                eigene = haupt.custom_properties or {}
                if name not in eigene:
                    return name
                i = 2
                while f"{name} {i}" in eigene:
                    i += 1
                return f"{name} {i}"

            def geschuetzt(e, k) -> bool:
                return k in (e.custom_properties or {}) and bool(e.is_custom_property_protected(k))

            alte_pws = [alt_pw, *[a.password for a in andere]]
            alte_otps = [alt_otp, *[otps[str(a.uuid)][0] for a in andere]]
            # gewählte Felder: Werte aller Einträge vor dem Zusammenführen merken
            gewaehlte = {k[5:]: [(e, (e.custom_properties or {}).get(k[5:])) for e in alle]
                         for k, i in w.items() if k.startswith("feld:") and i in nach_id}
            for a in andere:
                fremd = a.custom_properties or {}
                self._url_setzen(haupt, ([a.url] if a.url else []) +
                                 [v for k, v in fremd.items() if k.startswith(("KP2A_URL", "URL_"))])
                for k, v in fremd.items():
                    if not v:
                        continue
                    if k.startswith(FELD_DUBLETTE):
                        alte_pws.append(v)
                        continue
                    if k.startswith(FELD_TOTP_DUBLETTE):
                        alte_otps.append(v)
                        continue
                    if k.startswith(self._SONDER) or k in gewaehlte or k in otps[str(a.uuid)][1]:
                        continue
                    eigene = haupt.custom_properties or {}
                    # fremde Stellen/Takt würden den vorhandenen Code verfälschen
                    if not eigene.get(k) and not (neu_otp and k in _OTP_EINSTELLUNGEN):
                        haupt.set_custom_property(k, v, protect=geschuetzt(a, k))      # leer → auffüllen
                    elif eigene.get(k) != v and v not in [x for n, x in eigene.items() if n.startswith(k)]:
                        # ohne Wahl nichts verlieren: als „<Name> (Dublette)“ dazulegen
                        haupt.set_custom_property(frei(f"{k} (Dublette)"), v, protect=geschuetzt(a, k))
            for name, werte in gewaehlte.items():
                q = nach_id[w[f"feld:{name}"]]
                wert = (q.custom_properties or {}).get(name)
                if not wert:
                    continue
                schutz = any(geschuetzt(e, name) for e, _v in werte)
                haupt.set_custom_property(name, wert, protect=schutz)
                schon = {wert}
                for e, v in werte:
                    if v and v not in schon and geschuetzt(e, name):      # verborgene Verlierer behalten
                        schon.add(v)
                        haupt.set_custom_property(frei(f"{name} (Dublette)"), v, protect=True)
            eigene = haupt.custom_properties or {}
            gesehen = {haupt.password} | {v for k, v in eigene.items() if k.startswith(FELD_DUBLETTE)}
            for pw in alte_pws:
                if pw and pw not in gesehen:
                    gesehen.add(pw)
                    haupt.set_custom_property(frei(FELD_DUBLETTE), pw, protect=True)
            gesehen_otp = {totp_werte(neu_otp)} if neu_otp else set()
            gesehen_otp |= {totp_werte(v) for k, v in (haupt.custom_properties or {}).items()
                            if v and k.startswith(FELD_TOTP_DUBLETTE)}
            for t in alte_otps:
                if t and totp_werte(t) not in gesehen_otp:
                    gesehen_otp.add(totp_werte(t))
                    haupt.set_custom_property(frei(FELD_TOTP_DUBLETTE), t, protect=True)
            # im Dialog bearbeitet – EN: edited in the dialog
            if (t := w.get("name_text")) and isinstance(t, str) and t.strip():
                haupt.title = t.strip()
            if isinstance(w.get("benutzer_text"), str):
                haupt.username = w["benutzer_text"] if w["benutzer_text"].strip() else ""
            if isinstance(w.get("notizen_text"), str):
                haupt.notes = w["notizen_text"].strip()
            if isinstance(w.get("adressen_weg"), (list, tuple)):
                weg = set(w["adressen_weg"])                  # nur ausdrücklich abgewählte entfernen
                vorhanden = ([haupt.url] if haupt.url else []) + [
                    v for k, v in (haupt.custom_properties or {}).items() if k.startswith("KP2A_URL")]
                bleiben = [u for u in vorhanden if u not in weg]
                for k in [k for k, v in (haupt.custom_properties or {}).items() if k.startswith("URL_") and v in weg]:
                    haupt.delete_custom_property(k)
                for k in [k for k in (haupt.custom_properties or {}) if k.startswith("KP2A_URL")]:
                    haupt.delete_custom_property(k)
                haupt.url = bleiben[0] if bleiben else ""
                self._url_setzen(haupt, bleiben[1:])
            if isinstance(w.get("ordner_text"), str):          # im Dialog gewählter Pfad, leer = oberste Ebene
                g = self._gruppe_finden(kp, w["ordner_text"])
            else:
                g = q.group if (q := gewaehlt("ordner")) is not None else None
            if g is not None and g != haupt.group:
                kp.move_entry(haupt, g)
            for a in andere:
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

    @staticmethod
    def _gruppe_finden(kp, pfad: str):
        """Gruppe zum Pfad, Fehlendes wird angelegt. EN: group for a path, created if missing."""
        g = kp.root_group
        if pfad.strip("/ "):                        # gibt es genau so (auch Gruppen mit „/“ im Namen)
            from tresorwart.keepass import _gruppe_oder_none, _im_papierkorb
            korb = _gruppe_oder_none(kp, "recyclebin_group")
            for x in kp.groups:
                if x.path and "/".join(t or "" for t in x.path) == pfad and x != korb and not _im_papierkorb(x, korb):
                    return x
        for teil in [t.strip() for t in pfad.split("/") if t.strip()]:
            kind = next((x for x in g.subgroups if x.name == teil), None) or next(
                (x for x in g.subgroups if (x.name or "").casefold() == teil.casefold()), None)
            g = kind if kind is not None else kp.add_group(g, teil)
        return g

    def ordner_zuordnen(self, zuordnung: dict[str, str], pruefen=None) -> Aktion:
        if not zuordnung:
            raise BwFehler(tr("Nichts zu verschieben"))

        def arbeit(kp):
            from tresorwart.ordner import ist_import_ordner
            n = weg = 0
            from tresorwart.keepass import _gruppe_oder_none, _im_papierkorb
            papierkorb = _gruppe_oder_none(kp, "recyclebin_group")
            for item_id, pfad in zuordnung.items():
                if pruefen is not None:
                    pruefen()
                e = self._eintrag(kp, item_id)
                jetzt = "/".join(x for x in (e.group.path if e.group is not None else []) if x)
                if not pfad.strip("/ ") or _im_papierkorb(e, papierkorb) or (
                        jetzt and not ist_import_ordner(jetzt)):
                    weg += 1
                    continue
                g = self._gruppe_finden(kp, pfad)
                if e.group != g:
                    kp.move_entry(e, g)
                    n += 1
            text = ntr("{n} Eintrag in Ordner verschoben", "{n} Einträge in Ordner verschoben", n).format(n=n)
            if weg:
                text += " · " + ntr("{n} übersprungen (hat schon einen Ordner oder ist geteilt)",
                                    "{n} übersprungen (haben schon einen Ordner oder sind geteilt)", weg).format(n=weg)
            return Aktion("ordner", text)
        return self._ausfuehren(arbeit)

    @staticmethod
    def _ordner_lesen(kp) -> tuple[dict[str, str], set[str], dict]:
        """(ID → Pfad, belegte IDs, ID → Gruppe) ohne Wurzel, Papierkorb und Vorlagen. Gruppen mit
        Notizen gelten als belegt. EN: without root, recycle bin, templates; groups with notes count as used."""
        from tresorwart.keepass import _gruppe_oder_none, _vorlagen_gruppe
        tabu = {g.uuid for g in (_gruppe_oder_none(kp, "recyclebin_group"), _vorlagen_gruppe(kp)) if g is not None}
        pfade, belegt, gruppen = {}, set(), {}

        def lauf(g, vorne):
            for kind in g.subgroups:
                i, pfad = str(kind.uuid), f"{vorne}{kind.name or ''}"
                if kind.uuid in tabu:
                    if vorne:                        # Elternordner von Papierkorb/Vorlagen nie löschen
                        belegt.add(str(g.uuid))
                    continue
                pfade[i], gruppen[i] = pfad, kind
                if kind.entries or (kind.notes or "").strip():
                    belegt.add(i)
                lauf(kind, pfad + "/")
        lauf(kp.root_group, "")
        # frühere Ordner von Einträgen im Papierkorb (KDBX 4.1) fürs Wiederherstellen behalten
        # EN: keep former folders of trashed entries so they can be restored
        korb = _gruppe_oder_none(kp, "recyclebin_group")
        for knoten in korb._element.iter("PreviousParentGroup") if korb is not None else ():
            try:
                belegt.add(str(uuid.UUID(bytes=base64.b64decode(knoten.text or ""))))
            except ValueError:
                continue
        return pfade, belegt, gruppen

    def leere_ordner(self) -> list[tuple[str, str]]:
        with self.c._sperre:
            kp = self.c._kp
        if kp is None:
            raise BwFehler(tr("Tresor ist gesperrt"))
        return _leere(*self._ordner_lesen(kp)[:2])

    def leere_ordner_loeschen(self, ids: list[str], pruefen=None) -> Aktion:
        def arbeit(kp):
            pfade, belegt, gruppen = self._ordner_lesen(kp)
            leer = dict(_leere(pfade, belegt))
            n = weg = 0
            for i in sorted(dict.fromkeys(ids), key=lambda x: -len(gruppen[x].path) if x in gruppen else 0):
                if pruefen is not None:
                    pruefen()
                if i not in leer or gruppen[i].subgroups or gruppen[i].entries:
                    weg += 1
                    continue
                kp.delete_group(gruppen[i])
                n += 1
            if not n:
                raise BwFehler(tr("Kein Ordner gelöscht – keiner davon ist noch leer"))
            return Aktion("ordner_leer", _leer_text(n, weg))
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
