"""Ein Nebenspeicher Schritt für Schritt aufgeräumt: was fehlt im Haupttresor, was ist dort neuer,
was steht doppelt und kann weg – und was bleibt warum stehen. Reine Logik ohne GTK.
EN: tidy up one other store step by step: what is missing in the main vault, what is newer, what is
duplicated and can go – and what stays and why. Pure logic, no GTK.

Die Regeln „darf weg“ gelten für Anzeige und Löschen gleichermaßen; gelöscht wird trotzdem erst nach
frischem Einlesen (bereinigen.py)."""

from __future__ import annotations

from dataclasses import dataclass, field

from tresorwart import abgleich, domains

# Gründe, warum etwas stehen bleibt
IGNORIERT, OHNE_ADRESSE, MEHRDEUTIG, GESCHUETZT, UNKLAR, UEBERHOLT, NUR_IMPORT, MIT_BEIWERK = (
    "ignoriert", "ohne_adresse", "mehrdeutig", "geschuetzt", "unklar", "ueberholt", "nur_import",
    "mit_beiwerk")
# davon: hier liegt womöglich noch etwas, das der Haupttresor nicht hat
KLAEREN = (MEHRDEUTIG, UNKLAR, UEBERHOLT, NUR_IMPORT, MIT_BEIWERK)


def beiwerk_gesichert(beiwerk: frozenset[str], tresor: list) -> bool:
    """Mit dem Zugang verschwinden dort auch Notiz, Einmalcode, Felder …: nur, wenn ein Eintrag im Haupttresor
    all das genau so hat."""
    return not beiwerk or any(beiwerk <= e.beiwerk for e in tresor)


def gleich_darf_weg(host: str | None, benutzer: str, tresor: list) -> bool:
    """Gleiches Passwort. Ohne Benutzer nur, wenn ein Tresor-Eintrag genau diese Adresse hat."""
    return bool(benutzer.strip()) or not host or any(host in e.hosts for e in tresor)


def veraltet_darf_weg(host: str | None, benutzer: str, geaendert, tresor: list) -> bool:
    """Anderes Passwort: gleicher Benutzer, gleiche Adresse (nicht nur Domain), Tresor eindeutig jünger
    (ein bloßes Anlagedatum zählt nicht: nach einem Import ist das nur der Importtag)."""
    wer = benutzer.strip().casefold()
    return bool(wer and host and geaendert) and any(
        e.benutzer.strip().casefold() == wer and host in e.hosts and e.pw_datum_belegt and e.pw_geaendert
        and e.pw_geaendert > geaendert
        for e in tresor)


@dataclass
class Plan:
    fehlt: list = field(default_factory=list)                         # Funde: übernehmen
    neuer: list = field(default_factory=list)                         # Funde: Passwort übernehmen
    doppelt: list[tuple] = field(default_factory=list)                # (Fund, ref): kann weg
    veraltet: list[tuple] = field(default_factory=list)               # (Fund, ref): kann auf Wunsch weg
    bleibt: dict[str, int] = field(default_factory=dict)              # Grund → Anzahl Einträge
    reste: list[tuple] = field(default_factory=list)                  # (Fund, ref, Grund) zu „bleibt“

    @property
    def offen(self) -> bool:
        return bool(self.fehlt or self.neuer or self.doppelt or self.veraltet)

    @property
    def zu_klaeren(self) -> int:
        return sum(self.bleibt.get(g, 0) for g in KLAEREN)

    @property
    def leer(self) -> bool:
        return not (self.offen or self.bleibt)


def planen(schluessel: str, funde: list, eintraege: list, ignoriert, geblieben=frozenset()) -> Plan:
    """schluessel: Quelle.schluessel; ignoriert(fund) → bool; geblieben: (schluessel, ref), die beim
    letzten Löschen nach der strengen Prüfung stehen geblieben sind."""
    nach_id = {e.id: e for e in eintraege}
    neuer = [f for f in funde if f.kategorie == abgleich.NEUER]
    p = Plan()

    def bleibt(grund: str, f, refs: list[str]):
        p.bleibt[grund] = p.bleibt.get(grund, 0) + len(refs)
        p.reste += [(f, r, grund) for r in refs]

    for f in funde:
        refs = [r for k, r in f.fundstellen if k == schluessel]
        if not refs:
            continue
        if f.kategorie != abgleich.GLEICH and f.kategorie != abgleich.OHNE_ADRESSE and ignoriert(f):
            bleibt(IGNORIERT, f, refs)
        elif f.kategorie == abgleich.OHNE_ADRESSE:
            bleibt(OHNE_ADRESSE, f, refs)
        elif f.kategorie == abgleich.FEHLT:
            p.fehlt.append(f)
        elif f.kategorie == abgleich.NEUER:
            da = [nach_id[i] for i in f.tresor_ids if i in nach_id]      # zusammengeführte zählen nicht mehr
            e = da[0] if len(da) == 1 else None
            if e is None or e.geteilt:
                bleibt(MEHRDEUTIG, f, refs)
            elif abgleich.juengere(f, neuer, ignoriert):
                bleibt(UEBERHOLT, f, refs)      # sonst käme ein älteres Passwort über das aktuelle
            elif not f.datum_belegt:
                bleibt(NUR_IMPORT, f, refs)     # womöglich alt und nur kürzlich importiert: einzeln entscheiden
            else:
                p.neuer.append(f)
        else:
            tresor = [nach_id[i] for i in f.tresor_ids if i in nach_id]
            host = domains.host_aus_uri(f.uri)
            # gerade erst übernommen und noch nicht neu eingelesen: die strenge Prüfung kommt beim Löschen
            if f.kategorie == abgleich.GLEICH:
                ziel, ok = p.doppelt, not tresor or gleich_darf_weg(host, f.benutzer, tresor)
            else:
                ziel, ok = p.veraltet, veraltet_darf_weg(host, f.benutzer, f.geaendert, tresor)
            for r in refs:
                if (schluessel, r) in f.geschuetzt:
                    bleibt(GESCHUETZT, f, [r])
                elif not ok or (schluessel, r) in geblieben:
                    bleibt(UNKLAR, f, [r])
                elif tresor and not beiwerk_gesichert(f.beiwerk.get((schluessel, r), frozenset()), tresor):
                    bleibt(MIT_BEIWERK, f, [r])
                else:
                    ziel.append((f, r))
    return p
