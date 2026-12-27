"""Einen Browser als Passwortspeicher auflösen: Was nach dem Aufräumen noch dort steht, kommt auf Wunsch in
den Haupttresor (Ordner „Aus Vivaldi“), danach wird dort alles gelöscht. Ohne GTK.
EN: retire a browser as a password store: leftovers are imported into the main vault if wanted, then
everything is deleted there. No GTK.

Reihenfolge: erst übernehmen, dann den Haupttresor frisch lesen, dann löschen. Was behalten werden soll,
wird nur gelöscht, wenn genau der neue Eintrag mit genau diesem Passwort im Haupttresor steht. Was gelöscht
werden soll, hat der Benutzer einzeln so gewählt; gelöscht wird es nur, wenn es noch derselbe Zugang ist."""

from __future__ import annotations

from dataclasses import dataclass

from tresorwart import bereinigen, modell, schreiben
from tresorwart.bereinigen import Freigabe
from tresorwart.einstellungen import UMGANG_LOESCHEN
from tresorwart.fremdquellen import QuelleFehler, Stapel
from tresorwart.i18n import tr

ARTEN = ("firefox", "chromium")       # nur Browser; andere Speicher enthalten mehr als Web-Zugänge


@dataclass
class Rest:
    """Ein übrig gebliebener Zugang (refs: alle Stellen mit demselben Passwort in diesem Speicher)."""
    fund: object                      # abgleich.Fund
    refs: list[str]
    behalten: bool = True
    neu_id: str = ""                  # Eintrag im Haupttresor, sobald übernommen


@dataclass
class Aufgeloest:
    bereinigt: object = None          # bereinigen.Bereinigt oder None (es gab nichts zu löschen)
    rest: int | None = 0              # so viele Zugänge stehen noch dort; None = nicht feststellbar
    ohne_passwort: int = 0


def aufloesen(q, reste: list[Rest], ziel, haupt_client, haupt, ordner: str, staerke_fn, hauptpasswort, abbruch,
              alter_anwenden=lambda _e: None) -> Aufgeloest:
    """Im bw-Faden. Setzt neu_id in den Resten sofort, damit ein zweiter Versuch nichts doppelt anlegt."""
    grund = bereinigen.laeuft(q)
    if grund:
        raise QuelleFehler(grund)

    def lesen():
        haupt_client.synchronisieren()
        t = modell.aus_bw_liste(haupt_client.eintraege(), lambda _pw, _h: 0)
        alter_anwenden(t)
        return t

    tresor = []
    try:
        if any(r.neu_id for r in reste):
            tresor = lesen()
            if not tresor:                        # bw liefert kurz nach einem Sync manchmal nichts
                raise QuelleFehler(tr("Der Haupttresor antwortet gerade leer – nichts geändert, bitte gleich noch einmal"))
            pw = {e.id: e.pw_sha1 for e in tresor}
            for r in reste:
                if r.neu_id and pw.get(r.neu_id) != r.fund.pw_sha1:
                    r.neu_id = ""                 # inzwischen gelöscht oder geändert: neu übernehmen
        behalten = [r for r in reste if r.behalten]
        with Stapel() as stapel:
            for r in behalten:
                abbruch.schritt()
                if not r.neu_id:
                    r.neu_id = _uebernehmen(q, r, ziel, hauptpasswort, abbruch, stapel)
        if behalten:
            ziel.ordner_zuordnen({r.neu_id: ordner for r in behalten}, abbruch.pruefen)
        if not reste:
            return Aufgeloest(None, *_rest(q, hauptpasswort, abbruch))
        tresor = lesen()
        frei = {ref: Freigabe(r.fund.anzeige, r.fund.benutzer, r.fund.pw_sha1, r.neu_id if r.behalten else None)
                for r in reste for ref in r.refs}
        b = bereinigen.bereinigen(q, list(frei), UMGANG_LOESCHEN, "", tresor, staerke_fn, hauptpasswort,
                                  abbruch=abbruch, haupt=haupt, ausdruecklich=frei)
    finally:
        tresor.clear()
    try:
        return Aufgeloest(b, *_rest(q, hauptpasswort, abbruch))
    except Exception:  # noqa: BLE001 – gelöscht ist schon; nur die Schlusskontrolle fehlt
        return Aufgeloest(b, None)


def _uebernehmen(q, r: Rest, ziel, hauptpasswort, abbruch, stapel) -> str:
    """Alle Stellen des Zugangs zu einem Eintrag: Adressen und Notizen von allen, gelöscht werden ja auch alle."""
    f = r.fund
    alle = []
    try:
        for ref in r.refs:
            alle.append(q.klartext(ref, hauptpasswort, abbruch, pw_sha1=f.pw_sha1, stapel=stapel))
        if any(k.notiz_unlesbar for k in alle):
            raise QuelleFehler(tr("{name}: die Notiz dazu ist nicht lesbar – nichts gelöscht. Bitte im Browser ansehen "
                                  "oder den Zugang auf „Löschen“ stellen.").format(name=f.name or f.anzeige))
        abbruch.pruefen()
        k = alle[0]
        uris = list(dict.fromkeys(u for x in alle for u in x.uris)) or ([f.uri] if f.uri else [])
        notizen = "\n\n".join(dict.fromkeys(x.notizen for x in alle if x.notizen)) or None
        u = schreiben.Uebernahme(k.name or f.name or f.anzeige, k.benutzer, k.passwort, uris, k.totp, notizen)
    finally:
        for k in alle:
            k.leeren()
    return ziel.uebernehmen(u).neu_id or ""


def _rest(q, hauptpasswort, abbruch) -> tuple[int | None, int]:
    fremd = q.lesen(lambda _pw, _h: 0, hauptpasswort, abbruch)
    ohne = sum(1 for e in fremd if not e.pw_sha1)
    if q.extra.get("hinweis"):                    # nicht alles lesbar
        return None, ohne
    return len(fremd) - ohne, ohne
