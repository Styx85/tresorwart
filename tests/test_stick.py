"""USB-Schlüssel: gegen eine nach dem Firmware-Quelltext (trussed-secrets-app) nachgebaute Karte."""

import hashlib
import hmac
import json
import stat
import threading
import time

import pytest

from tresorwart import stick
from tresorwart.stick import StickFehler


class Simstick:
    """Nachbau der HMAC-Befehle: Nitrokey 3 (Put + ApiRequest) bzw. YubiKey 5 (nur Antwort)."""

    def __init__(self, art="nitrokey", geheimnis=None):
        self.art, self.geheimnis, self.gewaehlt = art, geheimnis, False
        self.stoerungen = 0
        self.stoerart = "belegt"
        self.beruehren = False
        self.fragen = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.gewaehlt = False

    def senden(self, apdu):
        _, ins, p1, p2, lc = apdu[:5]
        daten = apdu[5:5 + lc]
        assert len(apdu) == 5 + lc + 1 and apdu[-1] == 0
        if self.stoerungen:
            self.stoerungen -= 1
            raise StickFehler(self.stoerart)
        if ins == 0xA4:
            aid = stick.AID_NITROKEY if self.art == "nitrokey" else stick.AID_YUBIKEY
            self.gewaehlt = self.art in ("nitrokey", "yubikey") and daten == aid
            return b"", 0x9000 if self.gewaehlt else 0x6A82
        assert self.gewaehlt
        if ins == 1 and (p1, p2) == (0x38, 0):
            self.fragen += 1
            if len(daten) != 64:
                return b"", 0x6A80
            if self.beruehren:
                return b"", 0x6985
            if self.geheimnis is None:
                return b"", 0x6A82 if self.art == "nitrokey" else 0x9000
            if self.art == "nitrokey":
                n = daten[-1]
                if not 0 < n < 64 or daten[-n:] != bytes([n]) * n:
                    return b"", 0x6A80
                aufgabe = daten[:-n]
            else:
                aufgabe = daten.rstrip(daten[-1:])        # YubiKey streicht alle gleichen Endbytes
            return hmac.new(self.geheimnis, aufgabe, hashlib.sha1).digest(), 0x9000
        if ins == 1 and (p1, p2) == (0, 0) and self.art == "nitrokey":
            assert daten[0] == 0x71 and daten[2:2 + daten[1]] == b"HmacSlot2"
            wert = daten[2 + daten[1]:]
            assert wert[0] == 0x73 and wert[1] == len(wert) - 2 and wert[2] == 0x41
            if self.geheimnis is not None:
                return b"", 0x6983
            self.geheimnis = wert[4:]
            return b"", 0x9000
        return b"", 0x6D00


class Simsitzung:
    def __init__(self, sticks):
        self.sticks = sticks          # gemeinsames Wörterbuch Leser → Simstick

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def mit_karte(self):
        return list(self.sticks)

    def verbinden(self, leser):
        if leser not in self.sticks:
            raise StickFehler("karte")
        return self.sticks[leser]

    def warten(self, bekannt, ms):
        ende = time.monotonic() + ms / 1000
        while time.monotonic() < ende and list(self.sticks) == bekannt:
            time.sleep(0.005)


def _aufnehmen(s, ablage, klar="geheim", zweck="z"):
    leser = stick.einziger_stick(s)
    neu = stick.aufnehmen(s, leser, lambda a, c: stick.versiegeln(a, c, klar, zweck))
    stick.ersetzen(ablage, s, leser, neu, lambda a, e: stick.oeffnen(a, e, zweck))


def _leer():
    return {"version": 1, "sticks": []}


@pytest.mark.parametrize("neu", [Simstick(), Simstick("yubikey", b"k" * 20), Simstick("nitrokey", b"x" * 20)])
def test_einrichten_und_aufschliessen(neu):
    vorher = neu.geheimnis
    s, ablage = Simsitzung({b"A": neu}), _leer()
    _aufnehmen(s, ablage, "Öl & Passwort")
    assert vorher in (None, neu.geheimnis)          # ein belegter Platz bleibt, wie er war
    assert len(neu.geheimnis) == 20
    assert stick.aufschliessen(s, ablage, "z") == (b"A", "Öl & Passwort")
    assert "Passwort" not in json.dumps(ablage)


def test_falscher_zweck_und_fremder_stick():
    s, ablage = Simsitzung({b"A": Simstick()}), _leer()
    _aufnehmen(s, ablage)
    for sitzung, zweck in ((s, "anderer"), (Simsitzung({b"A": Simstick(geheimnis=b"f" * 20)}), "z"),
                           (Simsitzung({b"A": Simstick()}), "z")):
        with pytest.raises(StickFehler) as f:
            stick.aufschliessen(sitzung, ablage, zweck)
        assert f.value.art == "unbekannt"


def test_kein_stick_andere_karte_mehrere():
    for sticks, art in (({}, "kein_stick"), ({b"P": Simstick("perso")}, "kein_stick"),
                        ({b"A": Simstick(), b"B": Simstick()}, "mehrere")):
        with pytest.raises(StickFehler) as f:
            stick.einziger_stick(Simsitzung(sticks))
        assert f.value.art == art


def test_leerer_yubikey_wird_nicht_beschrieben():
    y = Simstick("yubikey")
    with pytest.raises(StickFehler) as f:
        _aufnehmen(Simsitzung({b"A": y}), _leer())
    assert y.geheimnis is None and f.value.art == "leer"
    y.geheimnis, y.beruehren = b"g" * 20, True
    with pytest.raises(StickFehler) as f:
        _aufnehmen(Simsitzung({b"A": y}), _leer())
    assert f.value.art == "beruehren"


def test_laenge_des_passworts_bleibt_verborgen():
    laengen = {len(stick.versiegeln(b"a" * 20, b"b" * 32, "x" * n, "z")["chiffrat"]) for n in (1, 20, 100)}
    assert len(laengen) == 1


def test_usb_kennung(tmp_path):
    for i, (v, p) in enumerate((("1d6b", "0002"), ("20a0", "4108"))):
        (tmp_path / str(i)).mkdir()
        (tmp_path / str(i) / "idVendor").write_text(v + "\n")
        (tmp_path / str(i) / "idProduct").write_text(p + "\n")
    assert not stick.usb_gesteckt(str(tmp_path))
    (tmp_path / "1" / "idProduct").write_text("42b2\n")
    assert stick.usb_gesteckt(str(tmp_path))


def test_mit_frist():
    frei = threading.Event()
    with pytest.raises(StickFehler) as f:
        stick.mit_frist(frei.wait, 0.05)
    assert f.value.art == "belegt"
    frei.set()
    assert stick.mit_frist(lambda: 5, 1) == 5
    with pytest.raises(KeyError):
        stick.mit_frist(lambda: {}["x"], 1)


def test_zwei_sticks_unabhaengig_und_ersetzen():
    a, b, ablage = Simstick(), Simstick(), _leer()
    _aufnehmen(Simsitzung({b"X": a}), ablage, "eins")
    _aufnehmen(Simsitzung({b"X": b}), ablage, "eins")
    assert len(ablage["sticks"]) == 2 and a.geheimnis != b.geheimnis
    _aufnehmen(Simsitzung({b"X": a}), ablage, "zwei")      # neues Passwort: nur a erneuert
    assert len(ablage["sticks"]) == 2
    assert stick.aufschliessen(Simsitzung({b"X": a}), ablage, "z")[1] == "zwei"
    assert stick.aufschliessen(Simsitzung({b"X": b}), ablage, "z")[1] == "eins"


def test_pruefwert():
    s = Simsitzung({b"A": Simstick()})
    neu = stick.aufnehmen(s, b"A", stick.pruefwert)
    assert stick.wiedererkennen(s, {"sticks": [neu]}) == b"A"
    with pytest.raises(StickFehler):
        stick.wiedererkennen(Simsitzung({b"A": Simstick(geheimnis=b"f" * 20)}), {"sticks": [neu]})
    with pytest.raises(StickFehler):
        stick.wiedererkennen(s, {"sticks": []})


def test_aufgabe_endet_nie_auf_fuellbyte(monkeypatch):
    folge = iter([b"a" * 31 + b"\x20", b"b" * 32])
    monkeypatch.setattr(stick.secrets, "token_bytes", lambda n: next(folge))
    assert stick.neue_aufgabe() == b"b" * 32


def test_datei(tmp_path):
    p = tmp_path / "neu" / "stick.json"
    assert stick.laden(p) == _leer()
    stick.speichern(p, {"version": 1, "sticks": [{"a": 1}]})
    assert stick.laden(p)["sticks"] == [{"a": 1}]
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert [x.name for x in p.parent.iterdir()] == ["stick.json"]
    for kaputt in ("", "[]", '{"version": 9, "sticks": []}', '{"version": 1}'):
        p.write_text(kaputt)
        with pytest.raises(StickFehler) as f:
            stick.laden(p)
        assert f.value.art == "datei"


def test_beschaedigter_eintrag():
    with pytest.raises(StickFehler) as f:
        stick.aufschliessen(Simsitzung({b"A": Simstick(geheimnis=b"g" * 20)}), {"sticks": [{"aufgabe": "YWFh"}]}, "z")
    assert f.value.art == "datei"


@pytest.fixture
def waechter(monkeypatch):
    monkeypatch.setattr(stick.Waechter, "PAUSE_S", 0.01)
    monkeypatch.setattr(stick.Waechter, "TAKT_MS", 30)
    laufend = []

    def bauen(sticks, ablage, sitzung=None):
        meldungen, da = [], threading.Event()

        def melden(x):
            meldungen.append(x)
            da.set()
        w = stick.Waechter(lambda s: stick.wiedererkennen(s, ablage), melden,
                           sitzung or (lambda: Simsitzung(sticks))).starten()
        laufend.append(w)
        return w, meldungen
    yield bauen
    for w in laufend:
        w.beenden()


def _bis(bedingung, s=3):
    ende = time.monotonic() + s
    while not bedingung():
        assert time.monotonic() < ende, "Zeit abgelaufen"
        time.sleep(0.005)


def _bekannt():
    k = Simstick()
    return k, {"sticks": [stick.aufnehmen(Simsitzung({b"A": k}), b"A", stick.pruefwert)]}


def test_waechter_stecken_und_abziehen(waechter):
    k, ablage = _bekannt()
    sticks = {}
    _, m = waechter(sticks, ablage)
    _bis(lambda: m == [False])
    sticks[b"A"] = k
    _bis(lambda: m == [False, True])
    sticks[b"B"] = Simstick("perso")           # anderer Leser dazu: nichts ändert sich
    time.sleep(0.1)
    assert m == [False, True]
    del sticks[b"A"]
    _bis(lambda: m == [False, True, False])
    sticks[b"C"] = Simstick(geheimnis=b"f" * 20)   # fremder Stick öffnet nichts
    time.sleep(0.1)
    assert m == [False, True, False]


def test_waechter_kurze_stoerung(waechter):
    k, ablage = _bekannt()
    k.stoerungen = 2
    _, m = waechter({b"A": k}, ablage)
    _bis(lambda: m == [True])


def test_waechter_lange_stoerung_erholt_sich(waechter):
    k, ablage = _bekannt()
    k.stoerungen = 9
    _, m = waechter({b"A": k}, ablage)
    _bis(lambda: m == [False, True])


def test_waechter_stummer_stick_wird_nicht_dauernd_befragt(waechter):
    k, ablage = _bekannt()
    k.stoerungen, k.stoerart = 10 ** 6, "karte"
    sticks = {b"A": k}
    _, m = waechter(sticks, ablage)
    _bis(lambda: m == [False])
    vorher = k.stoerungen
    time.sleep(0.3)
    assert k.stoerungen == vorher
    del sticks[b"A"]
    time.sleep(0.1)
    k.stoerungen = 0
    sticks[b"A"] = k
    _bis(lambda: m == [False, True])


def test_waechter_stummer_stick_wird_spaeter_erkannt(waechter, monkeypatch):
    monkeypatch.setattr(stick.Waechter, "WIEDER_S", 0.05)
    k, ablage = _bekannt()
    k.stoerungen, k.stoerart = 6, "karte"
    _, m = waechter({b"A": k}, ablage)
    _bis(lambda: m == [False, True])              # ohne Umstecken


def test_waechter_flatternder_leser(waechter):
    """Während der Suche kurz weg und wieder da: trotzdem erkennen."""
    k, ablage = _bekannt()
    folge = iter([[b"A"], []])            # erste Frage: da; in der Suche: weg; danach dauerhaft da

    class Sitzung(Simsitzung):
        def mit_karte(self):
            return next(folge, [b"A"])
    _, m = waechter({}, ablage, lambda: Sitzung({b"A": k}))
    _bis(lambda: m == [False, True])


def test_waechter_neu_pruefen_nimmt_kein_altes_ergebnis(waechter):
    k, ablage = _bekannt()
    sticks = {b"A": k}
    w, m = waechter(sticks, ablage)
    _bis(lambda: m == [True])
    gesehen = []
    original = w._erkennen

    def erkennen(s):
        erg = original(s)
        if not gesehen:                   # Anfrage kommt, während diese Suche schon läuft; dann abziehen
            gesehen.append("frage")
            w.neu_pruefen(lambda: gesehen.append(w.steckt))
            sticks.clear()
        return erg
    w._erkennen = erkennen
    w.neu_pruefen(lambda: None)
    _bis(lambda: len(gesehen) == 2)
    assert gesehen[1] is False


def test_waechter_neu_pruefen_uebersteht_dienstausfall(waechter):
    k, ablage = _bekannt()
    w, m = waechter({b"A": k}, ablage)
    _bis(lambda: m == [True])
    original, ausfall, gerufen = w._erkennen, [1], []

    def erkennen(s):
        if ausfall:
            ausfall.pop()
            raise StickFehler("kein_dienst")
        return original(s)
    w._erkennen = erkennen
    w.neu_pruefen(lambda: gerufen.append(w.steckt))
    _bis(lambda: gerufen == [True])


def test_waechter_dienst_faellt_aus(waechter, monkeypatch):
    k, ablage = _bekannt()
    aus = threading.Event()

    class Sitzung(Simsitzung):
        def __enter__(self):
            if aus.is_set():
                raise StickFehler("kein_dienst")
            return self

        def warten(self, bekannt, ms):
            if aus.is_set():
                raise StickFehler("kein_dienst")
            super().warten(bekannt, ms)
    w, m = waechter({}, ablage, lambda: Sitzung({b"A": k}))
    monkeypatch.setattr(w._ende, "wait", lambda s=None: time.sleep(0.01) or w._ende.is_set())
    _bis(lambda: m == [True])
    aus.set()
    _bis(lambda: m == [True, False])
    aus.clear()
    _bis(lambda: m == [True, False, True])


def test_waechter_unerwarteter_fehler_sperrt(waechter):
    k, ablage = _bekannt()
    kaputt = threading.Event()

    class Sitzung(Simsitzung):
        def mit_karte(self):
            if kaputt.is_set():
                raise RuntimeError("x")
            return super().mit_karte()
    _, m = waechter({}, ablage, lambda: Sitzung({b"A": k}))
    _bis(lambda: m == [True])
    kaputt.set()
    _bis(lambda: m == [True, False])


def test_warte_auf_stick():
    k, ablage = _bekannt()
    sticks = {}
    erk = lambda s: stick.wiedererkennen(s, ablage)  # noqa: E731
    assert not stick.warte_auf_stick(erk, 0.1, 1, lambda: Simsitzung(sticks))
    threading.Timer(0.1, lambda: sticks.update({b"A": k})).start()
    assert stick.warte_auf_stick(erk, 1, 2, lambda: Simsitzung(sticks))


# ------------------------------------------------------------------ Anbindung in der App (ohne Fenster)
class _Client:
    def __init__(self, passwort):
        self.passwort, self.offen = passwort, False

    def entsperren(self, pw):
        from tresorwart.bwclient import BwFehler
        if pw != self.passwort:
            raise BwFehler("Invalid master password.")
        self.offen = True


def test_app_einrichten_und_entsperren(tmp_path, monkeypatch):
    seite = pytest.importorskip("tresorwart.stick_seite")
    from tresorwart.bwclient import BwFehler
    sticks = {b"A": Simstick()}
    monkeypatch.setattr(stick, "Pcsc", lambda: Simsitzung(sticks))
    monkeypatch.setattr(seite.time, "sleep", lambda _s: None)
    pfad = tmp_path / "konto" / "stick.json"
    seite.einrichten(pfad, "Geheim-1")
    assert "Geheim-1" not in pfad.read_text()
    c = _Client("Geheim-1")
    sticks[b"A"].stoerungen, sticks[b"A"].stoerart = 2, "karte"
    seite.entsperren(pfad, c)
    assert c.offen
    with pytest.raises(BwFehler, match="hinterlegte|stored"):
        seite.entsperren(pfad, _Client("geändert"))
    d = json.loads(pfad.read_text())                 # beschädigter Eintrag: verständlicher Fehler
    del d["sticks"][0]["salz"]
    pfad.write_text(json.dumps(d))
    with pytest.raises(StickFehler) as f:
        seite.einrichten(pfad, "Geheim-1")
    assert f.value.art == "datei"
    sticks.clear()
    with pytest.raises(BwFehler):
        seite.entsperren(pfad, c)
