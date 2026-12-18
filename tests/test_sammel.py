"""Sammel-Übernahme auf der Abgleich-Seite (Logik ohne Fenster: Dialog und Ausführung ersetzt).
EN: bulk import on the sync page (logic without window: dialog and execution stubbed)."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

gi = pytest.importorskip("gi")
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from tresorwart import abgleich  # noqa: E402
from tresorwart.abgleich_seite import AbgleichSeite  # noqa: E402
from tresorwart.modell import Eintrag  # noqa: E402

T1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
T2 = datetime(2026, 6, 1, tzinfo=timezone.utc)


class Quelle:
    schluessel = "ff"
    name = "Firefox"
    art = "firefox"

    def __init__(self):
        self.gelesen = []

    def klartext(self, ref, _hp, _abbruch, pw_sha1=None):
        self.gelesen.append(ref)
        return SimpleNamespace(passwort=f"pw-{ref}", uris=[], leeren=lambda: None)


class Ziel:
    def __init__(self):
        self.ersetzt = []

    def passwort_ersetzen(self, item_id, pw, uris, erwartet_sha1=None):
        self.ersetzt.append((item_id, pw))
        return SimpleNamespace(text="ok")


def eintrag(i, geteilt=False):
    return Eintrag(id=i, name=f"E{i}", benutzer="max", uris=[], hat_passwort=True, pw_sha1="A", staerke=4,
                   pw_geaendert=T1, hat_totp=False, hat_passkey=False, geteilt=geteilt)


def fund(ref, kat=abgleich.NEUER, ids=("e1",), geaendert=T2):
    return abgleich.Fund(kat, "example.com", "https://example.com", "max", "B", 4, geaendert,
                         tresor_ids=list(ids), fundstellen=[("ff", ref)])


class _Seite(AbgleichSeite):
    darf_schreiben = True          # nur in dieser Unterklasse, die echte Klasse bleibt unverändert


def seite(eintraege):
    s = _Seite.__new__(_Seite)
    q, z = Quelle(), Ziel()
    s.f = SimpleNamespace(eintraege=eintraege, profil=SimpleNamespace(art="bitwarden", titel="Tresor"),
                          demo=False, _uebersprungen=0, _toast=lambda t: s.toasts.append(t))
    s.toasts, s.quellen, s.mit_hp, s.auswahl, s._sammel_knoepfe = [], [q], set(), {}, {}
    s.schreibt, s.allgemein = False, SimpleNamespace(ignoriert=[], ignorier_schluessel=lambda t: "ign:" + t)
    s._ziel = lambda: z
    s.dialog = []
    s._bestaetigen = lambda titel, text, pwq, los, knopf, ft="": (s.dialog.append(text), los({}))
    s._ausfuehren = lambda ziel, arbeit, erledigt, wiederholen, rueck=None: erledigt(arbeit(SimpleNamespace(
        pruefen=lambda: None)))
    return s, q, z


def test_mehrere_neuere_ersetzen_je_eintrag_das_juengste():
    s, q, z = seite([eintrag("e1"), eintrag("e2"), eintrag("e3", geteilt=True)])
    alt = fund("r-alt", geaendert=T1.replace(month=3))
    neu = fund("r-neu")
    zwei = fund("r2", ids=("e2",))
    geteilt = fund("r3", ids=("e3",))
    abweichend = fund("r4", kat=abgleich.ABWEICHEND, ids=("e2",))
    s._sammeln(abgleich.NEUER, [alt, neu, zwei, geteilt, abweichend])
    assert sorted(z.ersetzt) == [("e1", "pw-r-neu"), ("e2", "pw-r2")]     # geteilt + abweichend nie
    assert neu.kategorie == abgleich.GLEICH and zwei.kategorie == abgleich.GLEICH
    assert "2 Einträgen" in s.dialog[0]


def test_haken_und_auswahl():
    s, q, z = seite([eintrag("e1")])
    f = fund("r1")
    s._haken(f, True)
    assert list(s.auswahl.values()) == [f]
    s._sammeln(abgleich.NEUER, list(s.auswahl.values()))          # einer → Einzel-Ersetzen-Dialog
    assert z.ersetzt == [("e1", "pw-r1")]


def test_nicht_sammelbar():
    s, q, z = seite([eintrag("e1")])
    assert not s._sammelbar(fund("r", kat=abgleich.ABWEICHEND))
    assert not s._sammelbar(fund("r", ids=("e1", "e2")))              # mehrere Ziele: erst Dubletten
    assert s._sammelbar(fund("r", kat=abgleich.FEHLT, ids=()))


def test_ausgeblendete_werden_nicht_uebernommen():
    s, q, z = seite([eintrag("e1")])
    f = fund("r1")
    s._haken(f, True)
    s.allgemein.ignoriert = [s._ign(f)]
    s._sammeln(abgleich.NEUER, list(s.auswahl.values()))
    assert z.ersetzt == []


def test_lokaler_tresor_hoechstens_journal_laenge(monkeypatch):
    from tresorwart import schreiben
    monkeypatch.setattr(schreiben, "JOURNAL_LAENGE", 2)
    s, q, z = seite([eintrag(f"e{i}") for i in range(4)])
    s.f.profil.art = "firefox"
    s._sync_warnung = lambda: ""
    s._sammeln(abgleich.NEUER, [fund(f"r{i}", ids=(f"e{i}",)) for i in range(4)])
    assert len(z.ersetzt) == 2 and "2 weitere" in s.dialog[0]
