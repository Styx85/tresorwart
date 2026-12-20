"""Bewertung aller Einträge: Gesundheit und Verbesserungen.

Reine Logik ohne Netz und ohne GTK – die Netz-Ergebnisse (HIBP, Verzeichnis)
werden hereingereicht, damit alles testbar ist.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from tresorwart import abgleich
from tresorwart import domains as dom
from tresorwart import wichtigkeit
from tresorwart.i18n import ntr, tr, zahl
from tresorwart.modell import AMPEL_REIHENFOLGE, GELB, GRAU, GRUEN, INFO, ROT, Befund, Eintrag
from tresorwart.verzeichnis import METHODEN_TEXT, Verzeichnis

ALT_TAGE = 365
# Übersetzer: Passwortstärke
STAERKE_TEXT = {0: tr("sehr schwach"), 1: tr("schwach"), 2: tr("mittel"), 3: tr("gut"), 4: tr("stark")}
_SCHWACH_TEXT = {0: tr("Passwort sehr schwach"), 1: tr("Passwort schwach")}
STARKE_2FA = {"totp", "u2f", "custom-software", "custom-hardware"}


@dataclass
class Einstellungen:
    alt_tage: int = ALT_TAGE
    zweifa_extern: set[str] = field(default_factory=set)   # Eintrags-IDs: 2FA außerhalb des Tresors aktiv
    extra_wichtig: dict[str, str] = field(default_factory=dict)


def _alter_text(tage: int) -> str:
    """Ganzer Befund-Satz (für Übersetzungen nicht aus Satzteilen zusammengesetzt)."""
    if tage >= 730:
        jahre = tage // 365
        return ntr("Passwort seit {n} Jahr nicht geändert", "Passwort seit {n} Jahren nicht geändert",
                   jahre).format(n=jahre)
    if tage >= 365:
        return tr("Passwort seit über einem Jahr nicht geändert")
    monate = tage // 30
    return ntr("Passwort seit {n} Monat nicht geändert", "Passwort seit {n} Monaten nicht geändert",
               monate).format(n=monate)


def _befunde_gesundheit(e: Eintrag, mehrfach: Counter, lecks: dict[str, int | None] | None,
                        einst: Einstellungen, jetzt: datetime, konten: Counter | None = None) -> list[Befund]:
    b: list[Befund] = []
    konten = mehrfach if konten is None else konten
    if e.dubletten:
        d = e.dubletten[0]
        n = len(d.tresor_ids)
        b.append(Befund("dublette", GELB, ntr("Doppelter Eintrag: {n} Eintrag für {seite} mit diesem Benutzer",
                                              "Doppelter Eintrag: {n} Einträge für {seite} mit diesem Benutzer",
                                              n).format(n=n, seite=d.domain)))
    if not e.hat_passwort:
        if not e.hat_passkey:
            b.append(Befund("kein_passwort", INFO, tr("Kein Passwort hinterlegt")))
    else:
        if lecks is not None and e.pw_sha1 in lecks:
            n = lecks[e.pw_sha1]
            if n is None:
                b.append(Befund("leck_unbekannt", INFO, tr("Leck-Prüfung fehlgeschlagen (kein Netz?)")))
            elif n > 0:
                anzahl = zahl(n)
                b.append(Befund("leck", ROT, ntr("Passwort steht {anzahl}-mal in bekannten Datenlecks",
                                                 "Passwort steht {anzahl}-mal in bekannten Datenlecks",
                                                 n).format(anzahl=anzahl)))
        if e.staerke is not None and e.staerke <= 1:
            b.append(Befund("schwach", ROT, _SCHWACH_TEXT[e.staerke]))
        elif e.staerke == 2:
            b.append(Befund("schwach", GELB, tr("Passwort nur mittelstark")))
        n = mehrfach.get(e.pw_sha1, 0)
        if n > 1 and konten.get(e.pw_sha1, 0) > 1:   # nur Dubletten desselben Kontos zählen nicht als „mehrfach“
            b.append(Befund("mehrfach", ROT, ntr("Gleiches Passwort in {n} Eintrag",
                                                          "Gleiches Passwort in {n} Einträgen", n).format(n=n)))
        if e.pw_geaendert is not None:
            geaendert = e.pw_geaendert if e.pw_geaendert.tzinfo else e.pw_geaendert.replace(tzinfo=timezone.utc)
            tage = (jetzt - geaendert).days
            if tage > einst.alt_tage:
                b.append(Befund("alt", GELB, _alter_text(tage)))
    gemeldet_http = False
    for u in e.uris:
        if dom.schema_aus_uri(u) != "http" or gemeldet_http:
            continue
        h = dom.host_aus_uri(u)
        if not h:
            continue
        gemeldet_http = True
        if dom.ist_lokal(h):
            b.append(Befund("lokal_http", INFO, tr("Unverschlüsselte Adresse im Heimnetz ({host})").format(host=h)))
        else:
            b.append(Befund("http", GELB, tr("Unverschlüsselte Adresse: http://{host}").format(host=h)))
    return b


def _befunde_verbesserung(e: Eintrag, verz: Verzeichnis, einst: Einstellungen) -> list[Befund]:
    b: list[Befund] = []
    if not verz.geladen:
        return b
    z = verz.zweifa_fuer(e.domains, e.hosts)
    if z and z.methoden and not e.hat_totp and not e.hat_passkey and e.id not in einst.zweifa_extern:
        methoden = [m for m in z.methoden if m in STARKE_2FA] or z.methoden
        text = ", ".join(METHODEN_TEXT.get(m, m) for m in methoden)
        stufe = ROT if e.wichtigkeit >= 3 and set(z.methoden) & STARKE_2FA else GELB
        b.append(Befund("2fa", stufe, tr("2FA möglich ({methoden}), im Tresor kein TOTP").format(methoden=text),
                         z.anleitung))
    p = verz.passkey_fuer(e.domains, e.hosts)
    if p and (p.ohne_passwort or p.als_zweiter_faktor) and not e.hat_passkey:
        text = (tr("Passkey möglich (statt Passwort), keiner im Tresor") if p.ohne_passwort
                else tr("Passkey möglich (als zweiter Faktor), keiner im Tresor"))
        b.append(Befund("passkey", INFO, text, p.anleitung))
    return b


def gruende(e: Eintrag) -> list[Befund]:
    """Was die Ampel rot oder gelb macht, Rot zuerst; ohne „doppelter Eintrag“."""
    return sorted((b for b in e.befunde if b.stufe in (ROT, GELB) and b.art != "dublette"), key=lambda b: b.stufe != ROT)


def ampel(befunde: list[Befund], hat_passwort: bool) -> str:
    stufen = {x.stufe for x in befunde}
    if ROT in stufen:
        return ROT
    if GELB in stufen:
        return GELB
    return GRUEN if hat_passwort else GRAU


def _konten_je_passwort(eintraege: list[Eintrag], dubl: list) -> Counter:
    """Wie viele verschiedene Konten ein Passwort nutzen – Dubletten (gleiche Seite, gleicher
    Benutzer) gelten als ein Konto.
    EN: how many distinct accounts use a password – duplicates (same site, same user) count as one."""
    wurzel: dict[str, str] = {}

    def finde(x: str) -> str:
        while wurzel.setdefault(x, x) != x:
            wurzel[x] = wurzel[wurzel[x]]
            x = wurzel[x]
        return x
    for d in dubl:
        for i in d.tresor_ids[1:]:
            wurzel[finde(i)] = finde(d.tresor_ids[0])
    return Counter(sha for sha, _ in {(e.pw_sha1, finde(e.id)) for e in eintraege if e.pw_sha1})


def bewerten(eintraege: list[Eintrag], lecks: dict[str, int | None] | None = None,
             verz: Verzeichnis | None = None, einst: Einstellungen | None = None,
             jetzt: datetime | None = None) -> None:
    """Setzt befunde, ampel und wichtigkeit an jedem Eintrag (in place)."""
    einst = einst or Einstellungen()
    verz = verz or Verzeichnis()
    jetzt = jetzt or datetime.now(timezone.utc)
    mehrfach = Counter(e.pw_sha1 for e in eintraege if e.pw_sha1)
    dubl = abgleich.dubletten(eintraege)
    for e in eintraege:
        e.dubletten = [d for d in dubl if e.id in d.tresor_ids]
    konten = _konten_je_passwort(eintraege, dubl)
    for e in eintraege:
        z = verz.zweifa_fuer(e.domains, e.hosts)
        e.wichtigkeit, e.wichtigkeit_grund = wichtigkeit.bewerte(
            e.domains, z.stichworte if z else [], einst.extra_wichtig)
        e.befunde = _befunde_gesundheit(e, mehrfach, lecks, einst, jetzt, konten) + _befunde_verbesserung(e, verz, einst)
        e.ampel = ampel(e.befunde, e.hat_passwort)


SORTIERUNGEN = [
    ("dringlich", tr("Dringlichkeit")),
    ("seite", tr("Nach Seite")),
    ("name", tr("Name A–Z")),
    ("alt", tr("Älteste Passwörter zuerst")),
    ("neu", tr("Zuletzt geändert zuerst")),
]
# Übersetzer: Gruppen-Überschriften der Liste („Prüfen“ = bitte ansehen)
_AMPEL_GRUPPE = {ROT: tr("Handlungsbedarf"), GELB: tr("Prüfen"), GRUEN: tr("In Ordnung"), GRAU: tr("Ohne Passwort")}


def _zeit(e: Eintrag) -> float:
    return e.pw_geaendert.timestamp() if e.pw_geaendert else 0.0


def _seite(e: Eintrag) -> str:
    return (e.domains or e.hosts or [""])[0]


def _alter_gruppe(e: Eintrag) -> str:
    if not e.pw_geaendert:
        return tr("Datum unbekannt")
    tage = (datetime.now(timezone.utc) - e.pw_geaendert).days
    for grenze, text in ((30, tr("Letzter Monat")), (365, tr("Letztes Jahr")), (3 * 365, tr("1–3 Jahre")),
                         (10 ** 6, tr("Älter als 3 Jahre"))):
        if tage < grenze:
            return text
    return tr("Älter als 3 Jahre")


def sortiert(eintraege: list[Eintrag], art: str = "dringlich") -> list[Eintrag]:
    name = lambda e: (e.name or "").casefold()  # noqa: E731
    if art == "name":
        return sorted(eintraege, key=lambda e: (_buchstabe(e.name) != "#", name(e), e.benutzer.casefold()))
    if art == "seite":
        n = seiten_anzahl(eintraege)
        # je Buchstabe erst die Seiten mit einem Eintrag, dann die mit mehreren (eigene Überschrift)
        # EN: per letter first sites with one entry, then those with several (own heading)
        return sorted(eintraege, key=lambda e: (_seite(e) == "", _buchstabe(_seite(e)) != "#", _buchstabe(_seite(e)),
                                                n.get(_seite(e), 0) > 1, _seite(e), name(e), e.benutzer.casefold()))
    if art == "alt":
        return sorted(eintraege, key=lambda e: (not e.pw_geaendert, _zeit(e), name(e)))
    if art == "neu":
        return sorted(eintraege, key=lambda e: (not e.pw_geaendert, -_zeit(e), name(e)))
    return sorted(eintraege, key=lambda e: (AMPEL_REIHENFOLGE.get(e.ampel, 9), -e.wichtigkeit, name(e)))


def _buchstabe(text: str) -> str:
    z = (text or "#")[:1].upper()
    return z if "A" <= z <= "Z" or z in "ÄÖÜ" else "#"


def seiten_anzahl(eintraege: list[Eintrag]) -> Counter:
    return Counter(_seite(e) for e in eintraege if _seite(e))


def gruppe(e: Eintrag, art: str = "dringlich", seiten: Counter | None = None) -> str:
    """Überschrift, unter der der Eintrag in der Liste steht. Bei Seite: eigene Überschrift für
    Seiten mit mehreren Einträgen, sonst der Anfangsbuchstabe (eine Überschrift je Einzel-Seite
    wäre zu unruhig).
    EN: heading for the entry in the list. By site: own heading for sites with several entries,
    otherwise the initial letter."""
    if art == "name":
        return _buchstabe(e.name)
    if art == "seite":
        s = _seite(e)
        if not s:
            return tr("Ohne Adresse")
        n = (seiten or {}).get(s, 0)
        if n > 1:
            return ntr("{seite} · {n} Eintrag", "{seite} · {n} Einträge", n).format(seite=s, n=zahl(n))
        return _buchstabe(s)
    if art in ("alt", "neu"):
        return _alter_gruppe(e)
    return _AMPEL_GRUPPE.get(e.ampel, "")


def zusammenfassung(eintraege: list[Eintrag]) -> dict[str, int]:
    """Nur Zahlen – z. B. für Meldungen an andere Programme."""
    z = Counter(e.ampel for e in eintraege)
    arten = Counter(b.art for e in eintraege for b in e.befunde)
    return {"gesamt": len(eintraege), "rot": z[ROT], "gelb": z[GELB], "gruen": z[GRUEN], "grau": z[GRAU],
            "lecks": arten["leck"], "schwach": arten["schwach"], "mehrfach": arten["mehrfach"],
            "alt": arten["alt"], "dubletten": len({id(d) for e in eintraege for d in e.dubletten}), "http": arten["http"], "ohne_2fa": arten["2fa"], "passkey_moeglich": arten["passkey"]}
