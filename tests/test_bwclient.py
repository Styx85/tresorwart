import json
import os
import sys
import time
from pathlib import Path

import pytest

from tresorwart.bwclient import BwClient, BwCodeNoetig, BwFehler

FAKE = str(Path(__file__).with_name("fake_bw.py"))


@pytest.fixture
def bw(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_BW_ARGV", str(tmp_path / "argv.log"))
    monkeypatch.delenv("FAKE_BW_LANGSAM", raising=False)
    c = BwClient(tmp_path / "daten", bw_pfad=FAKE)
    yield c
    c.beenden()


def argv(tmp_path):
    p = tmp_path / "argv.log"
    return [json.loads(z) for z in p.read_text().splitlines()] if p.exists() else []


def test_ablauf_und_kein_passwort_in_argv(bw, tmp_path):
    assert bw.status()["status"] == "locked"
    bw.entsperren("richtig")
    assert bw.entsperrt
    assert bw.eintraege()[0]["name"] == "A"
    bw.synchronisieren()
    bw.sperren()
    assert not bw.entsperrt and bw._prozess is None
    assert all("richtig" not in " ".join(a) for a in argv(tmp_path))
    assert (tmp_path / "daten").stat().st_mode & 0o777 == 0o700


def test_falsches_passwort(bw):
    with pytest.raises(BwFehler, match="Invalid master password"):
        bw.entsperren("falsch")
    assert not bw.entsperrt
    bw.entsperren("richtig")  # Verbindung ist danach weiter benutzbar
    assert bw.entsperrt


def test_anmelden_passwort_nur_in_umgebung(bw, tmp_path):
    bw.anmelden("t@example.com", "richtig", 0, "123456")
    assert bw.entsperrt
    login = [a for a in argv(tmp_path) if a[:1] == ["login"]][0]
    assert "richtig" not in login and "--passwordenv" in login
    assert login[login.index("--method") + 1] == "0" and "123456" in login


def test_email_code_anfordern(bw, tmp_path):
    with pytest.raises(BwCodeNoetig):
        bw.anmelden("t@example.com", "richtig", 1)
    assert not bw.entsperrt
    bw.anmelden("t@example.com", "richtig", 1, "4711")
    assert bw.entsperrt


def test_apikey_geheimnis_nur_in_umgebung(bw, tmp_path):
    with pytest.raises(BwFehler, match="incorrect"):
        bw.anmelden_apikey("user.x", "falsch", "richtig")
    bw.anmelden_apikey("user.x", "geheim", "richtig")
    assert bw.entsperrt
    assert all("geheim" not in " ".join(a) and "richtig" not in " ".join(a) for a in argv(tmp_path))


def test_apikey_ok_hauptpasswort_falsch_meldet_wieder_ab(bw, tmp_path):
    with pytest.raises(BwFehler, match="Invalid master password"):
        bw.anmelden_apikey("user.x", "geheim", "falsch")
    assert not bw.entsperrt and bw._prozess is None
    assert argv(tmp_path)[-1][:1] == ["logout"]


def test_eigene_ca_nur_fuer_bw(tmp_path, monkeypatch):
    monkeypatch.delenv("NODE_EXTRA_CA_CERTS", raising=False)
    c = BwClient(tmp_path / "d", bw_pfad=FAKE, ca_datei="/pfad/ca.pem")
    assert c._umgebung()["NODE_EXTRA_CA_CERTS"] == "/pfad/ca.pem"
    assert "NODE_EXTRA_CA_CERTS" not in os.environ


def test_zeitueberschreitung_beendet_bw(bw, monkeypatch):
    monkeypatch.setenv("FAKE_BW_LANGSAM", "2")  # gilt für den neu gestarteten Fake
    bw.entsperren("richtig")
    with pytest.raises(BwFehler):
        bw._anfrage("GET", "/list/object/items", zeit=0.3)
    # keine verschobene Antwort: Prozess ist weg, Tresor zu
    assert bw._prozess is None and not bw.entsperrt


def test_sperren_wartet_nicht_auf_laufende_anfrage(bw, monkeypatch):
    import threading
    monkeypatch.setenv("FAKE_BW_LANGSAM", "5")
    bw.entsperren("richtig")
    p = bw._prozess
    fehler = []
    t = threading.Thread(target=lambda: fehler.append(pytest.raises(BwFehler, bw.eintraege)))
    t.start()
    time.sleep(0.3)
    start = time.monotonic()
    bw.sperren()
    assert time.monotonic() - start < 2.5
    t.join(5)
    assert not t.is_alive() and fehler
    assert p.poll() is not None


def test_bw_fehlt(tmp_path):
    c = BwClient(tmp_path, bw_pfad=str(tmp_path / "gibtsnicht"))
    from tresorwart.bwclient import BwFehlt
    with pytest.raises(BwFehlt):
        c.status()


def test_status_ohne_anmeldung(bw, monkeypatch):
    monkeypatch.setenv("FAKE_BW_ABGEMELDET", "1")
    assert bw.status()["status"] == "unauthenticated"
    assert bw._prozess is None


def test_abmelden(bw):
    bw.entsperren("richtig")
    bw.abmelden()
    assert not bw.entsperrt and bw._prozess is None


def test_serve_fehler_bei_angemeldetem_profil_wird_gemeldet(bw, monkeypatch):
    monkeypatch.setenv("FAKE_BW_ABGEMELDET", "1")      # serve stirbt
    monkeypatch.setenv("FAKE_BW_CLI_STATUS", "locked")  # aber Konto ist angemeldet
    with pytest.raises(BwFehler, match="startet nicht"):
        bw.status()


def test_umgebung_ohne_geerbte_node_einstellungen(tmp_path, monkeypatch):
    monkeypatch.setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", "/fremd/ca.pem")
    monkeypatch.setenv("BW_SESSION", "x")
    env = BwClient(tmp_path / "bw")._umgebung()
    assert "NODE_TLS_REJECT_UNAUTHORIZED" not in env and "NODE_EXTRA_CA_CERTS" not in env
    assert "BW_SESSION" not in env and env["BW_NOINTERACTION"] == "true"


def test_kurz_unbekannte_eintraege_werden_nachgefragt(tmp_path, monkeypatch):
    """bw serve kennt direkt nach einem Sync seine Einträge kurz nicht."""
    from tresorwart import bwclient
    monkeypatch.setattr(bwclient, "NACHFRAGE_PAUSE_S", 0)
    c = BwClient(tmp_path / "d", bw_pfad=FAKE)
    antworten, n = [], [0]

    def einmal(methode, pfad, koerper, zeit):
        n[0] += 1
        a = antworten.pop(0) if antworten else BwFehler("Not found.")
        if isinstance(a, Exception):
            raise a
        return a
    c._anfrage_einmal = einmal
    antworten[:] = [BwFehler("Not found."), BwFehler("Not found."), {"id": "x"}]
    assert c._anfrage("POST", "/restore/item/x") == {"id": "x"} and n[0] == 3
    n[0] = 0
    with pytest.raises(BwFehler):                                 # wirklich weg: Schluss nach den Nachfragen
        c._anfrage("GET", "/object/item/y")
    assert n[0] == bwclient.NACHFRAGEN + 1
    n[0], antworten[:] = 0, [BwFehler("out of date")]
    with pytest.raises(BwFehler):                                 # andere Fehler nie wiederholen
        c._anfrage("PUT", "/object/item/y")
    assert n[0] == 1
    antworten[:] = [{"data": []}, {"data": [{"id": "a", "folderId": None}]}, {"data": []}]
    assert [e["id"] for e in c.eintraege()] == ["a"]
