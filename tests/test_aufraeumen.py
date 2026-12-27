"""Aufräum-Plan je Nebenspeicher: was übernommen wird, was weg darf, was warum bleibt."""
from datetime import datetime, timedelta, timezone

import pytest

from tresorwart import abgleich, aufraeumen, pruefung
from tresorwart.fremdquellen import FremdEintrag
from tresorwart.modell import GELB, INFO, ROT, Befund, aus_bw_liste

JETZT = datetime(2026, 1, 1, tzinfo=timezone.utc)
Q = "chromium:/p"


def _t(i, user, pw, uri, tage, orga=None):
    d = (JETZT - timedelta(days=tage)).isoformat()
    return {"id": i, "type": 1, "name": i, "creationDate": d, "organizationId": orga,
            "login": {"username": user, "password": pw, "passwordRevisionDate": d, "uris": [{"uri": uri}]}}


def _fe(ref, user, pw, uri, tage, quelle=Q, loeschbar=True):
    from tresorwart.modell import sha1_hex
    return FremdEintrag(quelle, uri, user, sha1_hex(pw), 3, JETZT - timedelta(days=tage), ref, quelle, ref,
                        loeschbar=loeschbar, datum_belegt=True)


def _tresor():
    return aus_bw_liste([
        _t("T-gleich", "anna", "pw-1", "https://a.example", 10),
        _t("T-alt", "anna", "pw-2", "https://b.example", 10),
        _t("T-neu", "anna", "pw-3", "https://c.example", 100),
        _t("T-d1", "anna", "pw-4", "https://d.example", 100), _t("T-d2", "anna", "pw-5", "https://d.example", 100),
        _t("T-org", "anna", "pw-6", "https://e.example", 100, "orga"),
        _t("T-leer", "anna", "pw-7", "https://www.f.example", 10),
    ], lambda _p, _h: 3)


FREMD = [
    _fe("gleich", "anna", "pw-1", "https://a.example", 50),
    _fe("veraltet", "anna", "x2", "https://b.example", 50),
    _fe("neuer", "anna", "x3", "https://c.example", 5),
    _fe("mehrfach", "anna", "x4", "https://d.example", 5),
    _fe("geteilt", "anna", "x6", "https://e.example", 5),
    _fe("fehlt", "anna", "x8", "https://g.example", 5),
    _fe("ignoriert", "anna", "x9", "https://h.example", 5),
    _fe("ohne-benutzer", "", "pw-7", "https://login.f.example", 5),
    _fe("geschuetzt", "anna", "pw-1", "https://a.example", 50, loeschbar=False),
    _fe("ohne-adresse", "anna", "y", "", 5),
    _fe("anderer", "anna", "x8", "https://g.example", 5, quelle="firefox:/f"),
]


def _plan(**kw):
    tresor = _tresor()
    erg = abgleich.abgleichen(tresor, FREMD)
    return aufraeumen.planen(Q, erg.funde, tresor, lambda f: f.anzeige == "h.example", **kw), erg, tresor


def test_jeder_eintrag_genau_einmal_einsortiert():
    p, _, _ = _plan()
    assert [f.name for f in p.fehlt] == ["fehlt"]
    assert [f.name for f in p.neuer] == ["neuer"]
    assert [r for _, r in p.doppelt] == ["gleich"]
    assert [r for _, r in p.veraltet] == ["veraltet"]
    assert p.bleibt == {aufraeumen.IGNORIERT: 1, aufraeumen.OHNE_ADRESSE: 1, aufraeumen.MEHRDEUTIG: 2,
                        aufraeumen.GESCHUETZT: 1, aufraeumen.UNKLAR: 1}
    n_q = sum(1 for e in FREMD if e.quelle_id == Q)
    assert 4 + sum(p.bleibt.values()) == n_q
    assert p.offen and not p.leer


def test_plan_passt_zur_strengen_pruefung():
    """Angezeigt wird zum Löschen nur, was die Prüfung vor dem Löschen auch durchlässt."""
    from tresorwart import bereinigen
    from tresorwart.fremdquellen import Quelle
    p, _, tresor = _plan()
    q = Quelle("chromium", "x", "/p")
    assert q.schluessel == Q
    fremd = [e for e in FREMD if e.quelle_id == Q]
    alle = {e.ref for e in fremd}
    assert bereinigen._erlaubte_refs(q, fremd, tresor, alle, False) == {r for _, r in p.doppelt}
    assert bereinigen._erlaubte_refs(q, fremd, tresor, alle, True) == {r for _, r in p.doppelt + p.veraltet}


def test_stehen_geblieben_wird_nicht_erneut_angeboten():
    p, _, _ = _plan(geblieben={(Q, "gleich")})
    assert p.doppelt == [] and p.bleibt[aufraeumen.UNKLAR] == 2


def test_gerade_uebernommen_zaehlt_als_doppelt():
    _, erg, tresor = _plan()
    f = next(f for f in erg.funde if f.anzeige == "g.example")
    f.kategorie, f.tresor_ids = abgleich.GLEICH, ["noch-nicht-eingelesen"]
    p = aufraeumen.planen(Q, erg.funde, tresor, lambda _f: False)
    assert "fehlt" in [r for _, r in p.doppelt] and "anderer" not in [r for _, r in p.doppelt]


def test_fremder_speicher_ist_leer():
    _, erg, tresor = _plan()
    assert aufraeumen.planen("keepass:/x", erg.funde, tresor, lambda _f: False).leer


def test_ampelgruende_rot_zuerst_ohne_dublette():
    e = _tresor()[0]
    e.befunde = [Befund("dublette", GELB, "d"), Befund("alt", GELB, "a"), Befund("passkey", INFO, "p"), Befund("leck", ROT, "l")]
    assert [b.art for b in pruefung.gruende(e)] == ["leck", "alt"]


def test_zwei_speicher_nur_das_juengste_wird_angeboten():
    tresor = aus_bw_liste([_t("T", "anna", "alt", "https://a.example", 100)], lambda _p, _h: 3)
    fx = "firefox:/f"
    fremd = [_fe("v", "anna", "vivaldi", "https://a.example", 20), _fe("f", "anna", "firefox", "https://a.example", 10, fx)]
    erg = abgleich.abgleichen(tresor, fremd)
    nie = lambda _f: False  # noqa: E731
    v, f = aufraeumen.planen(Q, erg.funde, tresor, nie), aufraeumen.planen(fx, erg.funde, tresor, nie)
    assert not v.neuer and v.bleibt == {aufraeumen.UEBERHOLT: 1} and v.zu_klaeren == 1 and len(f.neuer) == 1
    # Firefox ausgeblendet: dann ist Vivaldi dran
    assert len(aufraeumen.planen(Q, erg.funde, tresor, lambda x: x.name == "f").neuer) == 1
    # das jüngste übernommen, Tresor neu eingelesen: Vivaldi ist jetzt veraltet, Firefox doppelt
    tresor = aus_bw_liste([_t("T", "anna", "firefox", "https://a.example", 0)], lambda _p, _h: 3)
    abgleich.nachziehen(erg.funde, tresor)
    v, f = aufraeumen.planen(Q, erg.funde, tresor, nie), aufraeumen.planen(fx, erg.funde, tresor, nie)
    assert not v.neuer and len(v.veraltet) == 1 and len(f.doppelt) == 1


def test_veraltet_nur_fuer_genannte():
    from tresorwart import bereinigen
    from tresorwart.fremdquellen import Quelle
    _, _, tresor = _plan()
    fremd = [e for e in FREMD if e.quelle_id == Q]
    q = Quelle("chromium", "x", "/p")
    assert bereinigen._erlaubte_refs(q, fremd, tresor, {"gleich", "veraltet"}, {"gleich"}) == {"gleich"}
    assert bereinigen._erlaubte_refs(q, fremd, tresor, {"gleich", "veraltet"}, {"veraltet"}) == {"gleich", "veraltet"}


@pytest.mark.parametrize("neu_angelegt", [True, False])
def test_uebernommenes_alter_bleibt_erhalten(tmp_path, monkeypatch, neu_angelegt):
    """Erst nur Vivaldi übernommen (Tresor: Datum heute), später Firefox gelesen: dessen Passwort ist
    jünger als das aus Vivaldi und darf nie als veraltet gelten."""
    from tresorwart import bereinigen
    from tresorwart.einstellungen import Allgemein
    from tresorwart.fremdquellen import Quelle
    from tresorwart.modell import sha1_hex
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    a = Allgemein.laden()
    ziel = ("a.example", "anna") if neu_angelegt else "T"
    a.pw_daten_merken([(ziel, sha1_hex("vivaldi"), JETZT - timedelta(days=10), True)])
    assert "example" not in Allgemein.pfad().read_text() and "anna" not in Allgemein.pfad().read_text()
    (liste,) = Allgemein.laden().alter.values()
    assert len(liste[0].split("!")[0]) == 3                  # vom Passwort nur eine 12-Bit-Marke

    def tresor(pw="vivaldi"):
        t = aus_bw_liste([_t("T", "anna", pw, "https://a.example", 0)], lambda _p, _h: 3)
        Allgemein.laden().pw_daten_anwenden(t)
        return t
    fx = "firefox:/f"
    fremd = [_fe("f", "anna", "firefox", "https://a.example", 3, fx)]
    erg = abgleich.abgleichen(tresor(), fremd)
    p = aufraeumen.planen(fx, erg.funde, tresor(), lambda _f: False)
    assert len(p.neuer) == 1 and not p.veraltet
    q = Quelle("firefox", "x", "/f")
    assert bereinigen._erlaubte_refs(q, fremd, tresor(), {"f"}, True) == set()
    # im Tresor inzwischen selbst geändert: dann gilt wieder dessen Datum
    assert tresor("ganz neu")[0].pw_geaendert == JETZT


def test_unbekanntes_oder_blosses_anlagedatum_macht_nie_veraltet(tmp_path, monkeypatch):
    from tresorwart.einstellungen import Allgemein
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    roh = _t("T", "anna", "pw", "https://a.example", 0)
    roh["login"]["passwordRevisionDate"] = None             # z. B. CSV-Import: nur creationDate
    t = aus_bw_liste([roh], lambda _p, _h: 3)
    assert t[0].pw_geaendert == JETZT and not t[0].pw_datum_belegt
    erg = abgleich.abgleichen(t, [_fe("v", "anna", "x", "https://a.example", 50)])
    p = aufraeumen.planen(Q, erg.funde, t, lambda _f: False)
    assert not p.veraltet and p.bleibt == {aufraeumen.UNKLAR: 1}
    a = Allgemein.laden()
    a.pw_daten_merken([("T", t[0].pw_sha1, None, True)])
    a.pw_daten_anwenden(t)
    assert t[0].pw_geaendert == JETZT and not t[0].pw_datum_belegt       # nicht „neuer“ aus Unwissen


def test_nach_zusammenfuehren_nicht_mehr_mehrdeutig():
    _, erg, tresor = _plan()
    p = aufraeumen.planen(Q, erg.funde, [e for e in tresor if e.id != "T-d2"], lambda f: f.anzeige == "h.example")
    assert p.bleibt[aufraeumen.MEHRDEUTIG] == 1 and {f.name for f in p.neuer} == {"neuer", "mehrfach"}


def test_alter_merkt_altes_und_neues_passwort_je_eintrag(tmp_path, monkeypatch):
    from tresorwart.einstellungen import Allgemein
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    # fester Schlüssel: bei einem zufälligen trifft „pw0“ in 1 von 1000 Läufen eine vorhandene 12-Bit-Marke
    monkeypatch.setattr("tresorwart.einstellungen._installationsschluessel", lambda *_a: b"k" * 32)
    a = Allgemein.laden()
    for i in range(6):
        t = aus_bw_liste([_t("T", "anna", f"pw{i}", "https://a.example", 0)], lambda _p, _h: 3)[0]
        a.pw_daten_merken([("T", t.pw_sha1, JETZT - timedelta(days=100 - i), True)])
    (liste,) = a.alter.values()
    assert len(liste) == 4
    for i, tage in ((5, 95), (4, 96), (0, 0)):              # 0: schon verdrängt, Datum des Tresors
        t = aus_bw_liste([_t("T", "anna", f"pw{i}", "https://a.example", 0)], lambda _p, _h: 3)
        a.pw_daten_anwenden(t)
        assert t[0].pw_geaendert == JETZT - timedelta(days=tage)


def test_importdatum_im_nebenspeicher_belegt_nichts(tmp_path):
    """Nach einem CSV-Import steht überall der Importtag; daraus darf kein belegtes Passwortalter werden."""
    from test_fremdquellen import _chromium_profil, _chromium_wert, _webkit
    from tresorwart import fremdquellen
    w, imp = _chromium_wert("x", b"v10", b"peanuts"), _webkit(JETZT)
    prof = tmp_path / "Default"
    _chromium_profil(prof, [("https://import.example/", "anna", w, imp, imp, 0),
                            ("https://echt.example/", "anna", w, imp - 86_400_000_000, imp, 0)])
    q = fremdquellen.Quelle("chromium", "Vivaldi", str(prof), "vivaldi")
    assert [e.datum_belegt for e in q.lesen(lambda _p, _h: 3)] == [False, True]
    bw = fremdquellen.Quelle("bitwarden", "Zweitkonto")
    ohne, mit = _t("A", "anna", "x", "https://a.example", 0), _t("B", "anna", "y", "https://b.example", 0)
    ohne["login"]["passwordRevisionDate"], ohne["revisionDate"] = None, JETZT.isoformat()
    a, b = fremdquellen.items_zu_eintraegen(bw, [ohne, mit], lambda _p, _h: 3)
    assert a.geaendert == JETZT and not a.datum_belegt and b.datum_belegt


def test_alter_viele_auf_einmal_und_kaputte_werte(tmp_path, monkeypatch):
    from tresorwart.einstellungen import Allgemein
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    a = Allgemein.laden()
    e = [aus_bw_liste([_t("T", "anna", f"pw{i}", "https://a.example", 0)], lambda _p, _h: 3)[0] for i in range(6)]
    a.pw_daten_merken([("T", x.pw_sha1, JETZT - timedelta(days=100 - i), True) for i, x in enumerate(e)])
    a.pw_daten_anwenden(e)
    assert [x.pw_geaendert for x in e] == [JETZT - timedelta(days=100 - i) for i in range(6)]
    (k, liste), = a.alter.items()
    for rest, belegt in (("!2025-01-01", True), ("=2025-01-01T00:00:00+00:00", False), ("!Unsinn", False), ("", False)):
        a.alter = {k: [liste[0][:3] + rest]}
        e[0].pw_datum_belegt = True
        a.pw_daten_anwenden(e[:1])
        assert e[0].pw_datum_belegt is belegt and e[0].pw_geaendert.tzinfo


def test_blosses_importdatum_gilt_nicht_als_neuer():
    tresor = _tresor()
    f = _fe("imp", "anna", "uralt", "https://c.example", 1)
    f.datum_belegt = False
    p = aufraeumen.planen(Q, abgleich.abgleichen(tresor, [f]).funde, tresor, lambda _f: False)
    assert not p.neuer and p.bleibt == {aufraeumen.NUR_IMPORT: 1} and p.zu_klaeren == 1


def test_importdatum_verdraengt_nicht_das_belegt_juengere():
    tresor = aus_bw_liste([_t("T", "anna", "alt", "https://a.example", 100)], lambda _p, _h: 3)
    fx = "firefox:/f"
    v = _fe("v", "anna", "uralt", "https://a.example", 1)
    v.datum_belegt = False
    erg = abgleich.abgleichen(tresor, [v, _fe("f", "anna", "aktuell", "https://a.example", 7, fx)])
    nie = lambda _f: False  # noqa: E731
    assert [f.name for f in aufraeumen.planen(fx, erg.funde, tresor, nie).neuer] == ["f"]
    assert aufraeumen.planen(Q, erg.funde, tresor, nie).bleibt == {aufraeumen.NUR_IMPORT: 1}
