"""Abgleich der fremden Speicher mit dem Tresor – nur über Hashes, nie über Klartext.

Kategorien je Fundstelle (gleiche Adresse + Benutzer + Passwort aus mehreren Quellen werden
zusammengefasst):
  fehlt        im Tresor gibt es für diese Seite und diesen Benutzer nichts
  neuer        Tresor hat den Zugang, aber anderes Passwort, und die Fundstelle ist jünger
  abweichend   anderes Passwort, die Fundstelle ist älter (vermutlich veraltet)
  gleich       steht genau so im Tresor (kann später aus dem Browser weg)
  ohne_adresse Schlüsselbund-Einträge ohne erkennbare Webadresse
Außerdem Dubletten im Tresor: mehrere Einträge mit gleicher Seite und gleichem Benutzer.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from tresorwart import fremdquellen
from tresorwart.fremdquellen import FremdEintrag
from tresorwart.i18n import tr
from tresorwart.modell import Eintrag

FEHLT, NEUER, ABWEICHEND, GLEICH, OHNE_ADRESSE = "fehlt", "neuer", "abweichend", "gleich", "ohne_adresse"
KATEGORIEN = (
    (FEHLT, tr("Fehlt im Tresor")),
    (NEUER, tr("Anderswo neuer als im Tresor")),
    (ABWEICHEND, tr("Weicht ab – anderswo veraltet")),
    (GLEICH, tr("Gleich wie im Tresor")),
    (OHNE_ADRESSE, tr("Schlüsselbund ohne Webadresse")),
)


def _norm(benutzer: str) -> str:
    return (benutzer or "").strip().casefold()


@dataclass
class Fund:
    kategorie: str
    anzeige: str                  # Host oder Bezeichnung
    uri: str
    benutzer: str
    pw_sha1: str | None
    staerke: int | None
    geaendert: datetime | None
    quellen: list[str] = field(default_factory=list)
    tresor_ids: list[str] = field(default_factory=list)     # passende Tresor-Einträge
    name: str = ""                                          # Titel in der Quelle (KeePass, Schlüsselbund)
    fundstellen: list[tuple[str, str]] = field(default_factory=list)   # (Quelle.schluessel, ref)
    geschuetzt: set[tuple[str, str]] = field(default_factory=set)      # nie bereinigen
    gruppen: dict[tuple[str, str], str] = field(default_factory=dict)  # KeePass-Gruppe je Fundstelle

    @property
    def schluessel(self) -> str:
        return f"{self.kategorie}|{self.anzeige}|{_norm(self.benutzer)}|{self.pw_sha1}"

    @property
    def ignorier_text(self) -> str:
        """Grundlage für „ignorieren“: Kategorie, Seite, Benutzer und Passwort-Prüfwert – ändert
        sich eines davon (z. B. neues Passwort im Browser), taucht der Fall wieder auf. Gespeichert
        wird nur ein HMAC davon (Allgemein.ignorier_schluessel)."""
        seite = fremdquellen.PLATZHALTER_OHNE_ADRESSE if self.anzeige == tr(fremdquellen.PLATZHALTER_OHNE_ADRESSE) else self.anzeige
        return f"{self.kategorie}|{seite.casefold()}|{_norm(self.benutzer)}|{self.pw_sha1}"


@dataclass
class Dublette:
    domain: str
    benutzer: str
    tresor_ids: list[str]
    gleiches_passwort: bool


@dataclass
class Ergebnis:
    funde: list[Fund]
    dubletten: list[Dublette]
    ohne_passwort: int = 0

    def anzahl(self, kategorie: str) -> int:
        return sum(1 for f in self.funde if f.kategorie == kategorie)

    def von(self, kategorie: str) -> list[Fund]:
        return [f for f in self.funde if f.kategorie == kategorie]


def _passende(fe: FremdEintrag, nach_domain: dict[str, list[Eintrag]]) -> list[Eintrag]:
    kandidaten = nach_domain.get(fe.domain or "", [])
    if not _norm(fe.benutzer):
        return kandidaten
    return [e for e in kandidaten if _norm(e.benutzer) == _norm(fe.benutzer)]


def _kategorie(fe: FremdEintrag, passende: list[Eintrag]) -> str:
    if not fe.domain:
        return OHNE_ADRESSE
    if not passende:
        return FEHLT
    if any(e.pw_sha1 == fe.pw_sha1 for e in passende):
        return GLEICH
    tresor_zeit = max((e.pw_geaendert for e in passende if e.pw_geaendert), default=None)
    if fe.geaendert and (tresor_zeit is None or fe.geaendert > tresor_zeit):
        return NEUER
    return ABWEICHEND


def dubletten(tresor: list[Eintrag]) -> list[Dublette]:
    gruppen: dict[tuple[str, str], list[Eintrag]] = defaultdict(list)
    for e in tresor:
        if not e.hat_passwort or e.geteilt:      # Einträge einer Organisation nie zusammenführen
            continue
        for d in set(e.domains):
            gruppen[(d, _norm(e.benutzer))].append(e)
    out = []
    for (d, b), es in sorted(gruppen.items()):
        ids = list(dict.fromkeys(e.id for e in es))
        if len(ids) > 1:
            out.append(Dublette(d, es[0].benutzer or b, ids, len({e.pw_sha1 for e in es}) == 1))
    return out


def abgleichen(tresor: list[Eintrag], fremd: list[FremdEintrag]) -> Ergebnis:
    nach_domain: dict[str, list[Eintrag]] = defaultdict(list)
    for e in tresor:
        for d in e.domains:
            nach_domain[d].append(e)
    funde: dict[str, Fund] = {}
    ohne_pw = 0
    for fe in fremd:
        if not fe.pw_sha1:
            ohne_pw += 1
            continue
        passende = _passende(fe, nach_domain)
        kat = _kategorie(fe, passende)
        f = Fund(kat, fe.anzeige, fe.uri, fe.benutzer, fe.pw_sha1, fe.staerke, fe.geaendert,
                 tresor_ids=[e.id for e in passende], name=fe.name)
        alt = funde.get(f.schluessel)
        if alt is None:
            funde[f.schluessel] = alt = f
        elif fe.geaendert and (alt.geaendert is None or fe.geaendert > alt.geaendert):
            alt.geaendert = fe.geaendert
        if fe.quelle not in alt.quellen:
            alt.quellen.append(fe.quelle)
        if fe.quelle_id and (fe.quelle_id, fe.ref) not in alt.fundstellen:
            alt.fundstellen.append((fe.quelle_id, fe.ref))
            if not fe.loeschbar:
                alt.geschuetzt.add((fe.quelle_id, fe.ref))
            if fe.gruppe:
                alt.gruppen[(fe.quelle_id, fe.ref)] = fe.gruppe
        if not alt.name and fe.name:
            alt.name = fe.name
    reihenfolge = {k: i for i, (k, _) in enumerate(KATEGORIEN)}
    liste = sorted(funde.values(), key=lambda f: (reihenfolge[f.kategorie], f.anzeige.casefold(),
                                                  _norm(f.benutzer)))
    return Ergebnis(liste, dubletten(tresor), ohne_pw)
