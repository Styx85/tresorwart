"""Browser als Passwortspeicher auflösen: nichts verschwindet, das nicht belegt oder ausdrücklich freigegeben ist."""
import sqlite3
from types import SimpleNamespace

import pytest

from tests.test_fremdquellen import _chromium_profil, _chromium_wert, _webkit
from tests.test_bereinigen import T
from tresorwart import abgleich, aufloesen, aufraeumen, fremdquellen, schreiben
from tresorwart.aufloesen import Rest
from tresorwart.modell import sha1_hex


@pytest.fixture(autouse=True)
def eigene_daten(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "daten"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))


class Haupt:
    """Haupttresor und Schreibziel in einem."""
    def __init__(self):
        self.items, self.ordner, self.kaputt, self.n = [], {}, "", 0

    def uebernehmen(self, u):
        if self.kaputt == u.benutzer:
            raise schreiben.BwFehler("kaputt")
        self.n += 1
        i = f"N{self.n}"
        self.items.append({"id": i, "type": 1, "name": u.name, "notes": u.notizen, "login": {
            "username": u.benutzer, "password": u.passwort, "uris": [{"uri": x} for x in u.uris]}})
        u.leeren()
        return SimpleNamespace(neu_id=i)

    def ordner_zuordnen(self, z, pruefen):
        self.ordner.update(z)

    def synchronisieren(self):
        pass

    def eintraege(self):
        import copy
        return copy.deepcopy(self.items)


def w(t):
    return _chromium_wert(t, b"v10", b"peanuts")


@pytest.fixture
def lage(tmp_path):
    prof = tmp_path / "vivaldi/Default"
    _chromium_profil(prof, [(u, b, w(p), _webkit(T), _webkit(T), 0) for u, b, p in (
        ("https://a.example/", "anna", "behalten-1"), ("https://b.example/", "bob", "weg-2"),
        ("android://x@com.example/", "cleo", "ohne-adresse-3"))])
    con = sqlite3.connect(prof / "Login Data")
    con.execute("CREATE TABLE password_notes (parent_id INTEGER, value BLOB)")
    con.execute("INSERT INTO password_notes VALUES (1, ?)", (w("meine Notiz"),))
    con.commit()
    con.close()
    q = fremdquellen.Quelle("chromium", "Vivaldi (Default)", str(prof), "vivaldi")
    funde = abgleich.abgleichen([], q.lesen(lambda _p, _h: 3)).funde
    reste = {f.benutzer: Rest(f, [r for _, r in f.fundstellen]) for f in funde}
    return q, reste, Haupt()


def lauf(q, reste, h):
    return aufloesen.aufloesen(q, reste, h, h, None, "Aus Vivaldi", lambda _p, _h: 3, None, fremdquellen.Abbruch())


def noch(q):
    return sorted(e.benutzer for e in q.lesen(lambda _p, _h: 3))


def test_behalten_uebernimmt_dann_leer_und_rueckgaengig(lage):
    q, reste, h = lage
    reste["bob"].behalten = False
    erg = lauf(q, list(reste.values()), h)
    assert erg.rest == 0 and erg.bereinigt.anzahl == 3 and noch(q) == []
    assert {i["login"]["username"]: i["notes"] for i in h.items} == {"anna": "meine Notiz", "cleo": None}
    assert set(h.ordner.values()) == {"Aus Vivaldi"} and len(h.ordner) == 2
    erg.bereinigt.rueckgaengig()
    assert noch(q) == ["anna", "bob", "cleo"]


def test_fehler_beim_uebernehmen_loescht_nichts_und_zweiter_versuch_legt_nichts_doppelt_an(lage):
    q, reste, h = lage
    h.kaputt = "cleo"
    with pytest.raises(schreiben.BwFehler):
        lauf(q, list(reste.values()), h)
    assert noch(q) == ["anna", "bob", "cleo"] and [i["login"]["username"] for i in h.items] == ["anna", "bob"]
    h.kaputt = ""
    assert lauf(q, list(reste.values()), h).rest == 0
    assert [i["login"]["username"] for i in h.items] == ["anna", "bob", "cleo"]


def test_leerer_haupttresor_legt_nichts_doppelt_an(lage):
    q, reste, h = lage
    h.kaputt = "cleo"
    with pytest.raises(schreiben.BwFehler):
        lauf(q, list(reste.values()), h)
    h.eintraege = lambda: []                               # bw antwortet kurz nach dem Sync leer
    with pytest.raises(fremdquellen.QuelleFehler, match="noch einmal"):
        lauf(q, list(reste.values()), h)
    assert h.n == 2 and all(r.neu_id for k, r in reste.items() if k != "cleo")


def test_mehrere_stellen_adressen_und_notizen_kommen_alle_mit(lage):
    q, _, h = lage
    con = sqlite3.connect(f"{q.pfad}/Login Data")
    con.execute("INSERT INTO logins SELECT 'https://a.example:8443/x', username_value, password_value, date_created, "
                "date_password_modified, 0 FROM logins WHERE username_value = 'anna'")
    con.execute("INSERT INTO password_notes VALUES (4, ?)", (w("zweite Notiz"),))
    con.commit()
    con.close()
    f = next(f for f in abgleich.abgleichen([], q.lesen(lambda _p, _h: 3)).funde if f.benutzer == "anna")
    assert len(f.fundstellen) == 2
    lauf(q, [Rest(f, [r for _, r in f.fundstellen])], h)
    (i,) = h.items
    assert i["notes"] == "meine Notiz\n\nzweite Notiz" and noch(q) == ["bob", "cleo"]
    assert [u["uri"] for u in i["login"]["uris"]] == ["https://a.example/", "https://a.example:8443/x"]


@pytest.mark.parametrize("kaputt", [b"v10kurz", b"v11" + b"x" * 16])
def test_unlesbare_notiz_haelt_auf(lage, kaputt):
    q, reste, h = lage
    con = sqlite3.connect(f"{q.pfad}/Login Data")
    con.execute("INSERT INTO password_notes VALUES (1, ?)", (kaputt,))
    con.commit()
    con.close()
    fremdquellen_v11 = fremdquellen._chromium_v11_passwort
    fremdquellen._chromium_v11_passwort = lambda *_a: b"schluessel"
    try:
        with pytest.raises(fremdquellen.QuelleFehler, match="Notiz"):
            lauf(q, list(reste.values()), h)
        assert noch(q) == ["anna", "bob", "cleo"]
        reste["anna"].behalten = False
        assert lauf(q, list(reste.values()), h).rest == 0
    finally:
        fremdquellen._chromium_v11_passwort = fremdquellen_v11


def test_ohne_beleg_im_haupttresor_bleibt_es_stehen(lage):
    q, reste, h = lage
    h.eintraege = lambda: [{**i, "login": {**i["login"], "password": "anders"}} if i["login"]["username"] == "anna" else dict(i)
                           for i in h.items]
    erg = lauf(q, list(reste.values()), h)
    assert noch(q) == ["anna"] and erg.rest == 1 and erg.bereinigt.abgelehnt == set(reste["anna"].refs)


def test_geloescht_wird_nur_derselbe_zugang(lage):
    q, reste, h = lage
    for r in reste.values():
        r.behalten = False
    con = sqlite3.connect(f"{q.pfad}/Login Data")
    con.execute("UPDATE logins SET password_value = ? WHERE username_value = 'anna'", (w("inzwischen neu"),))
    con.execute("UPDATE logins SET origin_url = 'https://andere.example/' WHERE username_value = 'bob'")
    con.commit()
    con.close()
    erg = lauf(q, list(reste.values()), h)
    assert noch(q) == ["anna", "bob"] and erg.rest == 2 and h.items == []


def test_neues_seit_dem_abgleich_verhindert_aufgeloest(lage):
    q, reste, h = lage
    assert lauf(q, [reste["anna"]], h).rest == 2
    assert lauf(q, [], h).rest == 2 and lauf(q, [], h).bereinigt is None


def test_gleich_laut_vergleich_reicht_beim_aufloesen_nicht(lage):
    """„Behalten“ braucht den neuen Eintrag; ein anderer Eintrag mit demselben Passwort zählt nicht."""
    from tresorwart import bereinigen
    from tresorwart.modell import aus_bw_liste
    q, reste, h = lage
    f = reste["anna"].fund
    tresor = aus_bw_liste([{"id": "X", "type": 1, "name": "x", "login": {
        "username": "anna", "password": "behalten-1", "uris": [{"uri": "https://a.example"}]}}], lambda _p, _h: 3)
    frei = {reste["anna"].refs[0]: bereinigen.Freigabe(f.anzeige, f.benutzer, sha1_hex("behalten-1"), "")}
    b = bereinigen.bereinigen(q, list(frei), "loeschen", "", tresor, lambda _p, _h: 3, ausdruecklich=frei)
    assert b.anzahl == 0 and noch(q) == ["anna", "bob", "cleo"]


def test_plan_nennt_reste_mit_grund(lage):
    q, reste, h = lage
    p = aufraeumen.planen(q.schluessel, [r.fund for r in reste.values()], [], lambda f: f.benutzer == "bob")
    assert sorted((f.benutzer, g) for f, _, g in p.reste) == [("bob", aufraeumen.IGNORIERT), ("cleo", aufraeumen.OHNE_ADRESSE)]
    assert sum(p.bleibt.values()) == len(p.reste)


def test_jeder_grund_hat_einen_text():
    gi = pytest.importorskip("gi")
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from tresorwart.abgleich_seite import _REST_GRUND
    gruende = {v for k, v in vars(aufraeumen).items() if k.isupper() and isinstance(v, str)}
    assert gruende <= set(_REST_GRUND)
