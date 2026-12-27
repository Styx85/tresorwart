"""Verwechslungen und Verluste, die in 0.4.3 noch möglich waren (GitHub-Issues 1–21). Alle Daten erfunden."""

import re
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from tests.test_aufraeumen import JETZT, Q, _fe, _t
from tests.test_fremdquellen import _firefox_profil, nss_da
from tests.test_schreiben import FakeBw, _neu_oeffnen, kdbx  # noqa: F401
from tresorwart import abgleich, aufraeumen, bereinigen, domains, fremdquellen, hibp, keepass, schreiben
from tresorwart.bwclient import BwFehler
from tresorwart.modell import aus_bw_liste, sha1_hex, totp_werte

GEHEIM, ANDERES = "JBSWY3DPEHPK3PXP", "MFRGGZDFMZTWQ2LK"
NIE = lambda _f: False  # noqa: E731


def _tresor(*zeilen):
    return aus_bw_liste([_t(*z) for z in zeilen], lambda _p, _h: 3)


# --- 1: andere Subdomain, anderer Port
@pytest.mark.parametrize("uri", ["https://shop.firma.example", "https://login.firma.example:8443"])
def test_andere_adresse_nie_gesammelt_und_nie_geloescht(uri):
    tresor = _tresor(("T", "anna", "alt", "https://login.firma.example", 100))
    neuer, gleich = _fe("n", "anna", "neu", uri, 5), _fe("g", "anna", "alt", uri, 5)
    veraltet = _fe("v", "anna", "uralt", uri, 200)
    erg = abgleich.abgleichen(tresor, [neuer, gleich, veraltet])
    assert all(f.andere_adresse and f.nur_einzeln for f in erg.funde)
    p = aufraeumen.planen(Q, erg.funde, tresor, NIE)
    assert not (p.neuer or p.doppelt or p.veraltet) and sum(p.bleibt.values()) == 3
    q = fremdquellen.Quelle("chromium", "x", "/p")
    assert bereinigen._erlaubte_refs(q, [neuer, gleich, veraltet], tresor, {"n", "g", "v"}, True) == set()


def test_genaue_adresse_gewinnt_und_www_ist_egal():
    tresor = _tresor(("L", "anna", "a", "https://login.firma.example", 100), ("S", "anna", "b", "https://www.firma.example", 100))
    erg = abgleich.abgleichen(tresor, [_fe("x", "anna", "neu", "https://firma.example/anmelden", 5)])
    (f,) = erg.funde
    assert f.tresor_ids == ["S"] and not f.andere_adresse and f.kategorie == abgleich.NEUER
    assert [x.name for x in aufraeumen.planen(Q, erg.funde, tresor, NIE).neuer] == ["x"]


def test_fund_anderer_adresse_haelt_den_richtigen_nicht_auf():
    tresor = _tresor(("T", "anna", "alt", "https://login.firma.example", 100))
    erg = abgleich.abgleichen(tresor, [_fe("richtig", "anna", "neu", "https://login.firma.example", 20),
                                       _fe("fremd", "anna", "xy", "https://shop.firma.example", 5)])
    assert [f.name for f in aufraeumen.planen(Q, erg.funde, tresor, NIE).neuer] == ["richtig"]


def test_ohne_benutzer_nie_gesammelt():
    tresor = _tresor(("T", "anna", "alt", "https://a.example", 100))
    erg = abgleich.abgleichen(tresor, [_fe("x", "", "neu", "https://a.example", 5)])
    assert not aufraeumen.planen(Q, erg.funde, tresor, NIE).neuer


def test_geraete_und_dyndns_sind_verschiedene_seiten():
    d = domains.registrierbare_domain
    assert d("nas.fritz.box") != d("drucker.fritz.box") and d("a.myfritz.net") != d("b.myfritz.net")
    assert d("shop.example.com.co") == "example.com.co" and d("login.example.org") == "example.org"
    assert domains.adresse("https://WWW.a.example:443/x") == domains.adresse("a.example") == "a.example"
    assert domains.adresse("http://a.example:8080") == "a.example:8080" and domains.adresse("androidapp://x") == ""


# --- 2, 3, 7, 8, 12: KeePass
def _kp_aendern(c, fn):
    kp = _neu_oeffnen(c)
    fn(kp)
    kp.save(transformed_key=kp.transformed_key)


def _ohne_otp(e):
    for x in e._xpath('String/Key[text()="otp"]/..'):
        e._element.remove(x)


def _eintrag(kp, i):
    return next(e for e in kp.entries if str(e.uuid) == i)


def test_zusammenfuehren_behaelt_codes_und_felder(kdbx):  # noqa: F811
    c, a, b = kdbx

    def vor(kp):
        ea, eb = _eintrag(kp, a), _eintrag(kp, b)
        _ohne_otp(eb)
        ea.set_custom_property("TimeOtp-Secret-Base32", GEHEIM)
        for k, v in {"TOTP Seed": ANDERES, "TOTP Settings": "30;6", "otp-Backup-Codes": "11 22", "HmacOtp-Secret": "zz"}.items():
            eb.set_custom_property(k, v)
    _kp_aendern(c, vor)
    schreiben.ziel_fuer(c).zusammenfuehren(a, [b])
    e = _eintrag(_neu_oeffnen(c), a)
    werte = " ".join(v or "" for v in e.custom_properties.values()) + (e.otp or "")
    assert all(x in werte for x in (GEHEIM, ANDERES, "11 22", "zz"))


def test_zusammenfuehren_uebernimmt_code_samt_einstellungen(kdbx):  # noqa: F811
    c, a, b = kdbx

    def vor(kp):
        _ohne_otp(_eintrag(kp, b))
        _eintrag(kp, b).set_custom_property("TOTP Seed", GEHEIM)
        _eintrag(kp, b).set_custom_property("TOTP Settings", "60;8")
    _kp_aendern(c, vor)
    schreiben.ziel_fuer(c).zusammenfuehren(a, [b])
    e = _eintrag(_neu_oeffnen(c), a)
    assert totp_werte(e.otp) == totp_werte(f"otpauth://totp/x?secret={GEHEIM}&digits=8&period=60")


def test_geloeschte_gruppe_gilt_als_papierkorb(kdbx):  # noqa: F811
    c, a, b = kdbx

    def vor(kp):
        g = kp.add_group(kp.root_group, "Weg")
        kp.move_entry(_eintrag(kp, b), g)
        kp.trash_group(g)
    _kp_aendern(c, vor)
    z = schreiben.ziel_fuer(c)
    with pytest.raises(BwFehler, match="Papierkorb"):
        z.zusammenfuehren(a, [b])
    assert _eintrag(_neu_oeffnen(c), a).password == "kino-1"


def test_verweise_auf_andere_eintraege(kdbx):  # noqa: F811
    c, a, b = kdbx
    ref = a.replace("-", "").upper()

    def vor(kp):
        e = _eintrag(kp, b)
        e.username, e.password = f"{{REF:U@I:{ref}}}", f"{{REF:P@I:{ref}}}"
    _kp_aendern(c, vor)
    kp = _neu_oeffnen(c)
    item = keepass.als_item(_eintrag(kp, b), kp)
    assert (item["login"]["username"], item["login"]["password"]) == ("max", "kino-1")
    with pytest.raises(BwFehler, match="verweist"):
        schreiben.ziel_fuer(c).zusammenfuehren(a, [b])


def test_weitere_adresse_ueberschreibt_keine(kdbx):  # noqa: F811
    c, a, _ = kdbx
    _kp_aendern(c, lambda kp: _eintrag(kp, a).set_custom_property("KP2A_URL_1", "https://eins.example"))
    schreiben.ziel_fuer(c).passwort_ersetzen(a, "kino-2", ["https://zwei.example", "https://drei.example"])
    werte = set(_eintrag(_neu_oeffnen(c), a).custom_properties.values())
    assert {"https://eins.example", "https://zwei.example", "https://drei.example"} <= werte


def test_blosses_geheimnis_wird_otpauth():
    for t in (GEHEIM, "jbsw y3dp ehpk 3pxp", f"steam://{GEHEIM}"):
        neu = keepass.otp_fuer_keepass(t, "A & B")
        assert neu.startswith("otpauth://totp/A%20%26%20B?") and totp_werte(neu) == totp_werte(t)
    assert keepass.otp_fuer_keepass("otpauth://totp/x?secret=A") == "otpauth://totp/x?secret=A"
    assert keepass.otp_fuer_keepass(None) is None


# --- 6: Rückgängig nach einem Fehler mittendrin fortsetzen
def _wackelig(bw, nr, treffer, danach=False):
    """Die nr-te passende Anfrage scheitert; danach=True: ausgeführt, nur die Antwort geht verloren."""
    echt, n = bw._anfrage, [0]

    def anfrage(m, pfad, *a, **k):
        if treffer(m, pfad):
            n[0] += 1
            if n[0] == nr:
                if danach:
                    echt(m, pfad, *a, **k)
                raise BwFehler("Netz weg")
        return echt(m, pfad, *a, **k)
    bw._anfrage = anfrage


def _bw_mit(n):
    bw = FakeBw()
    ids = [bw._anfrage("POST", "/object/item", {
        "type": 1, "name": f"E{i}", "folderId": None, "notes": None,
        "login": {"username": "anna", "password": f"pw{i}", "uris": [{"uri": "https://a.example"}]}})["id"] for i in range(n)]
    return bw, ids


@pytest.mark.parametrize("danach", [False, True])
def test_rueckgaengig_ordner_zweiter_anlauf(danach):
    bw, ids = _bw_mit(3)
    z = schreiben.Schreiber(bw)
    z.ordner_zuordnen({i: "Bank" for i in ids})
    _wackelig(bw, 2, lambda m, p: m == "PUT", danach)
    with pytest.raises(BwFehler):
        z.rueckgaengig()
    z.rueckgaengig()
    assert all(bw.items[i]["folderId"] is None for i in ids)


@pytest.mark.parametrize("danach", [False, True])
@pytest.mark.parametrize("wo", ["PUT", "/restore/"])
def test_rueckgaengig_zusammenfuehren_zweiter_anlauf(wo, danach):
    bw, ids = _bw_mit(3)
    z = schreiben.Schreiber(bw)
    z.zusammenfuehren(ids[0], ids[1:])
    _wackelig(bw, 1, lambda m, p: wo in (m, p[:9]), danach)
    with pytest.raises(BwFehler):
        z.rueckgaengig()
    assert "Dublette" in str(bw.items[ids[0]].get("fields")) or set(bw.items) == set(ids)      # nie nur im Papierkorb
    z.rueckgaengig()
    assert set(bw.items) == set(ids) and not bw.papierkorb and not bw.items[ids[0]].get("fields")


def test_zusammenfuehren_loeschantwort_verloren():
    bw, ids = _bw_mit(3)
    z = schreiben.Schreiber(bw)
    _wackelig(bw, 1, lambda m, p: m == "DELETE", True)
    with pytest.raises(BwFehler):
        z.zusammenfuehren(ids[0], ids[1:])
    assert len(bw.papierkorb) == 1
    z.rueckgaengig()
    assert set(bw.items) == set(ids)


def test_rueckgaengig_neu_loeschantwort_verloren():
    bw, _ = _bw_mit(1)
    z = schreiben.Schreiber(bw)
    z.uebernehmen(schreiben.Uebernahme("Shop", "s", "s-1"))
    _wackelig(bw, 1, lambda m, p: m == "DELETE", True)
    with pytest.raises(BwFehler):
        z.rueckgaengig()
    z.rueckgaengig()
    assert len(bw.papierkorb) == 1 and z.letzte is None


def test_rueckgaengig_fremde_aenderung_bleibt_geschuetzt():
    bw, ids = _bw_mit(2)
    z = schreiben.Schreiber(bw)
    z.passwort_ersetzen(ids[0], "neu")
    bw.items[ids[0]]["notes"], bw.items[ids[0]]["revisionDate"] = "von woanders", "x"
    with pytest.raises(BwFehler, match="anderswo"):
        z.rueckgaengig()


# --- 9: eine kaputte Zeile verhindert nicht das ganze Profil
def test_chromium_kaputte_laenge():
    assert fremdquellen._chromium_entschluesseln(b"v10kurz", {b"v10": b"k" * 16}) is None


# --- 21: Firefox' eigene Sync-Anmeldung
@nss_da
def test_firefox_sync_anmeldung_wird_uebergangen(tmp_path):
    _firefox_profil(tmp_path, "", [
        {"uri": "chrome://FirefoxAccounts", "benutzer": "kennung", "passwort": "{}", "geaendert_ms": None},
        {"uri": "https://y.example", "benutzer": "v", "passwort": "pw-y", "geaendert_ms": None}])
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "firefox")
    assert [e.benutzer for e in q.lesen(lambda _p, _h: 3)] == ["v"]


# --- 10: Konto je Stapel nur einmal öffnen
def test_stapel_oeffnet_einmal(monkeypatch):
    offen, zu = [], []

    class C:
        def eintraege(self):
            return [{"id": str(i), "login": {"username": "u", "password": f"p{i}", "uris": []}} for i in range(3)]

        def beenden(self):
            zu.append(1)
    monkeypatch.setattr(fremdquellen, "_konto_oeffnen", lambda *_a: offen.append(1) or C())
    q = fremdquellen.Quelle("bitwarden", "x", "/p")
    with fremdquellen.Stapel() as s:
        assert [q.klartext(str(i), "h", stapel=s).passwort for i in range(3)] == ["p0", "p1", "p2"]
        assert (len(offen), len(zu)) == (1, 0)
    assert zu and not s._offen
    q.klartext("0", "h")
    assert len(offen) == len(zu) == 2


# --- 15, 16: Leck-Prüfung
def _hashes(n):
    return [sha1_hex(str(i)) for i in range(n)]


def test_leckpruefung_abbrechen():
    los, frei, n = threading.Event(), threading.Event(), []

    def abrufen(_p):
        n.append(1)
        los.set()
        frei.wait(5)
        return ""
    p, erg = hibp.HibpPruefer(abrufen, parallel=2), []
    t = threading.Thread(target=lambda: erg.append(p.pruefe(_hashes(100))))
    t.start()
    los.wait(5)
    p.abbrechen()
    t.join(2)
    frei.set()
    assert not t.is_alive() and erg == [None]
    time.sleep(0.1)
    assert len(n) <= 2 and not p._cache


def test_leckpruefung_gibt_ohne_netz_auf():
    n = []

    def kaputt(_p):
        n.append(1)
        raise OSError
    erg = hibp.HibpPruefer(kaputt, parallel=2).pruefe(_hashes(200))
    assert len(erg) == 200 and set(erg.values()) == {None} and len(n) <= hibp.FEHLER_GRENZE + 2


# --- 18: alle übersetzten Dateien stehen in POTFILES
def test_potfiles_vollstaendig():
    basis = Path(__file__).parent.parent
    mit_texten = {f"tresorwart/{p.name}" for p in (basis / "tresorwart").glob("*.py")
                  if re.search(r"(?<!\w)n?tr\(", p.read_text(encoding="utf-8"))}
    assert mit_texten <= set((basis / "po/POTFILES").read_text().split())


# --- aus der Gegenprüfung
def test_ignoriert_bleibt_ignoriert_bei_anderer_einsortierung():
    f = abgleich.Fund(abgleich.ABWEICHEND, "a.example", "https://a.example", "anna", "AB", 3, JETZT)
    alt = f.ignorier_text
    f.kategorie = abgleich.NEUER
    assert alt in f.ignorier_texte and f.ignorier_text in f.ignorier_texte


def test_zwei_ports_sind_zwei_zugaenge():
    from tresorwart.abgleich_seite import AbgleichSeite
    erg = abgleich.abgleichen([], [_fe("nas", "admin", "n", "http://box.example:5000", 5),
                                   _fe("kamera", "admin", "k", "http://box.example:8080", 50)])
    assert len({AbgleichSeite._zugang(f) for f in erg.funde}) == 2
    assert domains.adresse("https://nas.example:99999") != domains.adresse("https://nas.example")


def test_codes_in_besonderer_schreibweise():
    def w(otp=None, **felder):
        return totp_werte(keepass.einmalcode(otp, {k.replace("_", " "): v for k, v in felder.items()})[0])
    soll = totp_werte(f"otpauth://totp/x?secret={GEHEIM}&digits=8&algorithm=SHA256")
    assert w(f"key={GEHEIM}&step=30&size=8&otpHashMode=Sha256") == soll
    zaehler = f"key={GEHEIM}&type=hotp&counter=3"
    assert keepass.einmalcode(zaehler, {})[0] == zaehler == keepass.otp_fuer_keepass(zaehler)
    assert w(f"key={GEHEIM}&type=totp&step=60&size=8")[1:3] == ("8", "60")
    assert keepass.otp_fuer_keepass("jbswy3dpehpk3pxpjbswkey=").startswith("otpauth://")      # nur zufällig „key=“
    assert keepass.einmalcode(f"otpauth://totp/x?secret={GEHEIM}&encoder=steam", {})[0] == f"steam://{GEHEIM}"
    assert w(TOTP_Seed=GEHEIM, TOTP_Settings="60;8;https://zeit.example")[1:3] == ("8", "60")
    code, felder = keepass.einmalcode(None, {"TOTP Seed": GEHEIM, "TOTP Settings": "abc;6"})
    assert code == GEHEIM and felder == {"TOTP Seed"}
    assert keepass.otp_fuer_keepass(f" otpauth://totp/x?secret={GEHEIM}") == f"otpauth://totp/x?secret={GEHEIM}"


def test_fremde_einstellungen_verfaelschen_den_code_nicht(kdbx):  # noqa: F811
    c, a, b = kdbx

    def vor(kp):
        _eintrag(kp, a).set_custom_property("TOTP Seed", GEHEIM)
        eb = _eintrag(kp, b)
        eb.otp = f"otpauth://totp/x?secret={ANDERES}&digits=8&period=60"
        eb.set_custom_property("TOTP Seed", ANDERES + "AA")
        eb.set_custom_property("TOTP Settings", "60;8")
    _kp_aendern(c, vor)
    schreiben.ziel_fuer(c).zusammenfuehren(a, [b])
    e = _eintrag(_neu_oeffnen(c), a)
    assert totp_werte(keepass.einmalcode(e.otp, e.custom_properties)[0]) == totp_werte(GEHEIM)


def test_nicht_aufloesbarer_verweis_ist_kein_passwort(kdbx):  # noqa: F811
    c, a, b = kdbx

    def vor(kp):
        _eintrag(kp, a).password, _eintrag(kp, b).password = "{REF:P@O:etwas}", "{ref:p@i:00}"
    _kp_aendern(c, vor)
    kp = _neu_oeffnen(c)
    assert [keepass.als_item(_eintrag(kp, i), kp)["login"]["password"] for i in (a, b)] == ["", ""]
    with pytest.raises(BwFehler, match="verweist"):
        schreiben.ziel_fuer(c).passwort_ersetzen(a, "neu")
