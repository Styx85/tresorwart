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

from tresorwart import domains, fremdquellen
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
    beiwerk: dict[tuple[str, str], frozenset[str]] = field(default_factory=dict)  # je Fundstelle (modell.merkmale)
    datum_belegt: bool = False                              # siehe FremdEintrag.datum_belegt
    # True: im Tresor passt nur die Domain (login.a.example/shop.a.example) – vielleicht ein anderes Konto
    # EN: only the domain matches – may be a different account
    andere_adresse: bool = False

    @property
    def schluessel(self) -> str:
        # fehlt der Zugang ganz, wird aus allen Ports ein Eintrag; sonst zählt jede Adresse für sich
        seite = "" if self.kategorie == FEHLT else domains.adresse(self.uri)
        return f"{self.kategorie}|{self.anzeige}|{seite}|{_norm(self.benutzer)}|{self.pw_sha1}"

    @property
    def nur_einzeln(self) -> bool:
        """Passwort nie gesammelt übernehmen: Adresse passt nicht genau, oder der Benutzer ist unbekannt."""
        return self.andere_adresse or not _norm(self.benutzer)

    @property
    def ignorier_texte(self) -> list[str]:
        """Ignoriert bleibt ein Fund auch, wenn er inzwischen anders einsortiert wird (fehlt/neuer/abweichend).
        EN: an ignored find stays ignored if it is merely classified differently."""
        rest = self.ignorier_text.split("|", 1)[1]
        return [f"{k}|{rest}" for k in (FEHLT, NEUER, ABWEICHEND)]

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
    """Einträge mit gleicher Domain und gleichem Benutzer; gibt es welche mit genau dieser Adresse, nur die."""
    kandidaten = nach_domain.get(fe.domain or "", [])
    if _norm(fe.benutzer):
        kandidaten = [e for e in kandidaten if _norm(e.benutzer) == _norm(fe.benutzer)]
    return [e for e in kandidaten if _gleiche_adresse(fe.uri, e)] or kandidaten


def _gleiche_adresse(uri: str, e: Eintrag) -> bool:
    return domains.adresse(uri) in e.adressen


def _kategorie(fe: FremdEintrag, passende: list[Eintrag]) -> str:
    if not fe.domain:
        return OHNE_ADRESSE
    if not passende:
        return FEHLT
    return _gegen_tresor(fe, passende)


def _gegen_tresor(f, passende: list[Eintrag]) -> str:
    """f: FremdEintrag oder Fund"""
    if any(e.pw_sha1 == f.pw_sha1 for e in passende):
        return GLEICH
    tresor_zeit = max((e.pw_geaendert for e in passende if e.pw_geaendert), default=None)
    if f.geaendert and (tresor_zeit is None or f.geaendert > tresor_zeit):
        return NEUER
    return ABWEICHEND


def nachziehen(funde: list[Fund], tresor: list[Eintrag]) -> None:
    """Nach Änderungen im Tresor neu einstufen: Wurde ein Passwort aus Speicher A übernommen, ist der Fund
    aus Speicher B für denselben Eintrag nicht mehr „neuer“ bzw. „gleich“.
    EN: re-classify after the vault changed: once store A's password was imported, store B's find for the
    same entry is no longer "newer" or "same"."""
    nach_id = {e.id: e for e in tresor}
    for f in funde:
        passende = [nach_id[i] for i in f.tresor_ids if i in nach_id]
        if f.kategorie in (NEUER, ABWEICHEND, GLEICH) and passende:
            f.kategorie = _gegen_tresor(f, passende)
            f.andere_adresse = not any(_gleiche_adresse(f.uri, e) for e in passende)


def juengere(fund: Fund, funde: list[Fund], ignoriert=lambda _f: False) -> list[Fund]:
    """Funde (aus allen Speichern) für denselben Tresor-Eintrag mit noch jüngerem, anderem Passwort.
    Ein bloßes Importdatum zählt nicht, sonst verdrängte ein frisch importiertes altes Passwort das richtige."""
    ids = set(fund.tresor_ids)
    return [x for x in funde if x is not fund and x.kategorie == NEUER and x.datum_belegt and x.pw_sha1 != fund.pw_sha1
            # womöglich ein anderes Konto: hält nur Funde derselben Adresse auf
            and (not x.andere_adresse or domains.adresse(x.uri) == domains.adresse(fund.uri))
            and ids & set(x.tresor_ids) and x.geaendert and (fund.geaendert is None or x.geaendert > fund.geaendert)
            and not ignoriert(x)]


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


def dubletten_gruppen(tresor: list[Eintrag]) -> list[list[Eintrag]]:
    """Dubletten zu Konten zusammengefasst: Einträge, die über eine gemeinsame Seite + Benutzer
    verbunden sind, bilden eine Gruppe (auch über mehrere Seiten hinweg). Jüngstes Passwort zuerst.
    EN: duplicates grouped into accounts: entries connected via a shared site + user form one group
    (also across several sites). Youngest password first."""
    nach_id = {e.id: e for e in tresor}
    wurzel: dict[str, str] = {}

    def finde(x: str) -> str:
        while wurzel.setdefault(x, x) != x:
            wurzel[x] = wurzel[wurzel[x]]
            x = wurzel[x]
        return x
    for d in dubletten(tresor):
        for i in d.tresor_ids[1:]:
            wurzel[finde(i)] = finde(d.tresor_ids[0])
    gruppen: dict[str, list[Eintrag]] = defaultdict(list)
    for i in list(wurzel):
        if i in nach_id:
            gruppen[finde(i)].append(nach_id[i])
    out = []
    for es in gruppen.values():
        if len(es) > 1:
            es.sort(key=lambda e: (e.pw_geaendert is not None, e.pw_geaendert.timestamp() if e.pw_geaendert else 0,
                                   e.id), reverse=True)
            out.append(es)
    out.sort(key=lambda es: ((es[0].domains or [""])[0], es[0].benutzer.casefold()))
    return out


def eindeutig(gruppe: list[Eintrag]) -> bool:
    """Ohne Rückfrage je Gruppe zusammenführbar: gleiches Passwort, Benutzer nicht leer (sonst können es
    verschiedene Konten sein), kein Passkey/Anhang, nichts Geteiltes.
    EN: mergeable in bulk: same password, non-empty user (else they may be different accounts),
    no passkey/attachment, nothing shared."""
    hosts = {tuple(sorted(e.hosts)) for e in gruppe}
    return (len({e.pw_sha1 for e in gruppe}) == 1 and gruppe[0].pw_sha1 is not None
            and all(_norm(e.benutzer) for e in gruppe)
            # dieselben Adressen: a.myfritz.net/b.myfritz.net oder eigene Subdomains sind oft verschiedene Konten
            # EN: identical hosts: a.myfritz.net/b.myfritz.net or own subdomains are often different accounts
            and len(hosts) == 1 and len({e.adressen for e in gruppe}) == 1 and bool(gruppe[0].hosts)
            and not any(domains.ist_lokal(h) for h in gruppe[0].hosts)
            and not any(e.hat_passkey or e.hat_anhang or e.geteilt for e in gruppe))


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
                 tresor_ids=[e.id for e in passende], name=fe.name, datum_belegt=fe.datum_belegt,
                 andere_adresse=bool(passende) and not any(_gleiche_adresse(fe.uri, e) for e in passende))
        alt = funde.get(f.schluessel)
        if alt is None:
            funde[f.schluessel] = alt = f
        elif fe.geaendert and (alt.geaendert is None or fe.geaendert > alt.geaendert):
            alt.geaendert, alt.datum_belegt = fe.geaendert, fe.datum_belegt
        if fe.quelle not in alt.quellen:
            alt.quellen.append(fe.quelle)
        if fe.quelle_id and (fe.quelle_id, fe.ref) not in alt.fundstellen:
            alt.fundstellen.append((fe.quelle_id, fe.ref))
            if not fe.loeschbar:
                alt.geschuetzt.add((fe.quelle_id, fe.ref))
            if fe.beiwerk:
                alt.beiwerk[(fe.quelle_id, fe.ref)] = fe.beiwerk
            if fe.gruppe:
                alt.gruppen[(fe.quelle_id, fe.ref)] = fe.gruppe
        if not alt.name and fe.name:
            alt.name = fe.name
    reihenfolge = {k: i for i, (k, _) in enumerate(KATEGORIEN)}
    liste = sorted(funde.values(), key=lambda f: (reihenfolge[f.kategorie], f.anzeige.casefold(),
                                                  _norm(f.benutzer)))
    return Ergebnis(liste, dubletten(tresor), ohne_pw)
