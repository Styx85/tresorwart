import pytest

from tresorwart import einstellungen as e


@pytest.fixture(autouse=True)
def xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("TRESORWART_BW_DATEN", raising=False)
    return tmp_path


def test_kein_fester_server():
    p = e.Profil.laden("standard")
    assert p.server == "" and p.titel == "Neues Konto" and p.untertitel == "noch nicht eingerichtet"
    assert e.start_profil() == "standard"


def test_konten_liste_zuletzt_und_entfernen(xdg):
    a = e.Profil(name="konto-a", email="b@x.de", server="https://vault.bitwarden.eu")
    a.speichern()
    b = e.Profil(name="konto-b", anzeige="Arbeit", server="https://vw.example.org")
    b.speichern()
    e.Profil(name="demo").speichern()
    assert [p.name for p in e.alle_profile()] == ["konto-b", "konto-a"]   # „Arbeit“ < „b@x.de“
    assert a.untertitel == "Bitwarden (EU)" and b.untertitel == "vw.example.org"
    assert e.start_profil() == "konto-b"
    e.zuletzt_merken("konto-a")
    assert e.start_profil() == "konto-a"
    a.bw_verzeichnis.mkdir(parents=True)
    (a.bw_verzeichnis / "data.json").write_text("{}")
    a.entfernen()
    assert not a.datenverzeichnis.exists() and not a.gespeichert()
    assert e.zuletzt() is None and e.start_profil() == "konto-b"
    assert e.neuer_name().startswith("konto-")


@pytest.fixture
def entwicklung():
    e.entwicklung_setzen(True)
    yield
    e.entwicklung_setzen(False)


def test_testumgebung_wird_nie_geloescht(xdg, monkeypatch, entwicklung):
    test = xdg / "testumgebung"
    test.mkdir()
    monkeypatch.setenv("TRESORWART_BW_DATEN", str(test))
    p = e.Profil(name="test")
    assert p.bw_verzeichnis == test
    p.speichern()
    p.entfernen()
    assert test.exists()


def test_entwicklungskonten_getrennt(xdg, monkeypatch):
    monkeypatch.setenv("TRESORWART_BW_DATEN", str(xdg / "x"))
    normal = e.Profil(name="test")
    assert normal.bw_verzeichnis != xdg / "x"          # Umlenkung nur mit --profil
    e.entwicklung_setzen(True)
    try:
        dev = e.Profil(name="test", email="t@x.de")
        dev.speichern()
        assert "entwicklung" in str(dev.pfad("test")) and "entwicklung" in str(dev.datenverzeichnis)
    finally:
        e.entwicklung_setzen(False)
    assert e.alle_profile() == []                     # nie in der normalen Kontenliste


def test_servername():
    assert e.server_name(None) == "Bitwarden (USA)"
    assert e.server_name("https://vault.bitwarden.com/") == "Bitwarden (USA)"
    assert e.server_name("https://vault.example.org:8443") == "vault.example.org:8443"
