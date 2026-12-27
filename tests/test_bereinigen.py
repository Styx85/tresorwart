"""Nebenspeicher bereinigen – nur was sicher im Haupttresor steht."""

import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from tresorwart import bereinigen, fremdquellen
from tresorwart.modell import merkmale
from tresorwart.einstellungen import UMGANG_LOESCHEN, UMGANG_MARKIEREN
from tests.test_fremdquellen import (HIER, _chromium_profil, _chromium_wert, _firefox_profil, _t, _webkit, nss_da,
                                     stark)

T = datetime(2025, 3, 1, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def eigene_daten(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "daten"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))


def _chromium(tmp_path):
    prof = tmp_path / ".config/chromium/Default"
    _chromium_profil(prof, [
        ("https://a.example/", "anna", _chromium_wert("gleich-1", b"v10", b"peanuts"), 0, _webkit(T), 0),
        ("https://b.example/", "bob", _chromium_wert("nur-hier", b"v10", b"peanuts"), 0, _webkit(T), 0),
        ("https://c.example/", "cleo", _chromium_wert("alt-pw", b"v10", b"peanuts"), 0, _webkit(T), 0),
    ])
    con = sqlite3.connect(prof / "Login Data")
    con.execute("CREATE TABLE password_notes (parent_id INTEGER, value BLOB)")
    con.executemany("INSERT INTO password_notes VALUES (?, ?)", [
        (1, _chromium_wert("Notiz 1", b"v10", b"peanuts")), (2, _chromium_wert("Notiz 2", b"v10", b"peanuts"))])
    con.commit()
    con.close()
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "chromium")
    tresor = [_t("A", "anna", "gleich-1", "https://a.example", 0), _t("C", "cleo", "neu-pw", "https://c.example", 999)]
    tresor[0].beiwerk = merkmale("Notiz 1\n")
    return prof, q, tresor


def _zeilen(prof):
    con = sqlite3.connect(prof / "Login Data")
    try:
        return ([r[0] for r in con.execute("SELECT username_value FROM logins ORDER BY rowid")],
                [r[0] for r in con.execute("SELECT parent_id FROM password_notes ORDER BY parent_id")])
    finally:
        con.close()


def test_chromium_nur_gleiche_und_rueckgaengig(tmp_path):
    prof, q, tresor = _chromium(tmp_path)
    alle = [e.ref for e in q.lesen(stark)]
    with pytest.raises(fremdquellen.QuelleFehler, match="Unbekannte Aktion"):
        bereinigen.bereinigen(q, alle, "stehen", "", tresor, stark)
    with pytest.raises(fremdquellen.QuelleFehler, match="nur bei KeePass"):
        bereinigen.bereinigen(q, alle, UMGANG_MARKIEREN, "x", tresor, stark)
    b = bereinigen.bereinigen(q, alle, UMGANG_LOESCHEN, "", tresor, stark)   # alle angefragt …
    assert b.anzahl == 1 and _zeilen(prof) == (["bob", "cleo"], [2])         # … nur „gleich“ gelöscht
    assert not b.sicherung and b.rueckgaengig_moeglich                      # Chromium: Sicherung nur im RAM
    b2 = bereinigen.bereinigen(q, alle, UMGANG_LOESCHEN, "", tresor, stark, mit_veralteten=True)
    assert b2.anzahl == 1 and _zeilen(prof)[0] == ["bob"]                   # fehlt im Tresor: bleibt immer
    with pytest.raises(fremdquellen.QuelleFehler, match="geändert"):
        b.rueckgaengig()                                                    # Reihenfolge: erst b2
    b2.rueckgaengig()
    b.rueckgaengig()
    assert _zeilen(prof) == (["anna", "bob", "cleo"], [1, 2])


def test_chromium_notiz_die_im_tresor_fehlt_haelt_den_zugang(tmp_path):
    from tresorwart import abgleich, aufraeumen
    prof, q, tresor = _chromium(tmp_path)
    ref = next(e.ref for e in q.lesen(stark) if e.benutzer == "anna")
    for im_tresor in (frozenset(), merkmale("andere")):
        tresor[0].beiwerk = im_tresor
        assert bereinigen.bereinigen(q, [ref], UMGANG_LOESCHEN, "", tresor, stark).anzahl == 0
        p = aufraeumen.planen(q.schluessel, [f for f in abgleich.abgleichen(tresor, q.lesen(stark)).funde
                                             if f.benutzer == "anna"], tresor, lambda _f: False)
        assert not p.doppelt and p.bleibt == {aufraeumen.MIT_BEIWERK: 1}
    con = sqlite3.connect(prof / "Login Data")
    con.execute("UPDATE password_notes SET value = ? WHERE parent_id = 1", (b"v10kaputt",))
    con.commit()
    con.close()
    assert next(e for e in q.lesen(stark) if e.ref == ref).beiwerk == {fremdquellen.UNLESBAR}
    assert _zeilen(prof) == (["anna", "bob", "cleo"], [1, 2])


def test_chromium_laeuft(tmp_path):
    prof, q, tresor = _chromium(tmp_path)
    os.symlink(f"rechner-{os.getpid()}", prof.parent / "SingletonLock")
    with pytest.raises(fremdquellen.QuelleFehler, match="schließen"):
        bereinigen.bereinigen(q, ["Login Data#1"], UMGANG_LOESCHEN, "", tresor, stark)
    os.unlink(prof.parent / "SingletonLock")
    os.symlink(f"{socket.gethostname()}-999999999", prof.parent / "SingletonLock")  # alte Sperre (Absturz)
    assert bereinigen.laeuft(q) is None
    (prof / "Preferences").write_text(json.dumps({"account_info": [{"email": "x"}]}))
    assert "Synchronisierung" in bereinigen.sync_hinweis(q)


@nss_da
def test_firefox_bereinigen_mit_sicherung(tmp_path):
    prof = _firefox_profil(tmp_path, "", [
        {"uri": "https://a.example", "benutzer": "anna", "passwort": "gleich-1", "geaendert_ms": None},
        {"uri": "https://b.example", "benutzer": "bob", "passwort": "nur-hier", "geaendert_ms": None}])
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "firefox")
    tresor = [_t("A", "anna", "gleich-1", "https://a.example", 0)]
    refs = [e.ref for e in q.lesen(stark)]
    os.symlink(f"127.0.0.1:+{os.getpid()}", prof / "lock")
    with pytest.raises(fremdquellen.QuelleFehler, match="Firefox schließen"):
        bereinigen.bereinigen(q, refs, UMGANG_LOESCHEN, "", tresor, stark)
    os.unlink(prof / "lock")
    vorher = (prof / "logins.json").read_bytes()
    b = bereinigen.bereinigen(q, refs, UMGANG_LOESCHEN, "", tresor, stark)
    assert b.anzahl == 1 and [e.benutzer for e in q.lesen(stark)] == ["bob"]
    assert open(b.sicherung, "rb").read() == vorher and oct(os.stat(b.sicherung).st_mode & 0o777) == "0o600"
    b.rueckgaengig()
    assert sorted(e.benutzer for e in q.lesen(stark)) == ["anna", "bob"]


@pytest.fixture
def kp_neben(tmp_path):
    pykeepass = pytest.importorskip("pykeepass")
    from tresorwart import einstellungen as E
    datei = tmp_path / "alt.kdbx"
    kp = pykeepass.create_database(str(datei), password="kp-alt-1")
    kp.add_entry(kp.root_group, "A", "anna", "gleich-1", url="https://a.example")
    kp.add_entry(kp.root_group, "B", "bob", "nur-hier", url="https://b.example")
    kp.save()
    E.Profil(name="konto-alt", art=E.ART_KEEPASS, datei=str(datei)).speichern()
    haupt = E.Profil(name="konto-haupt", art=E.ART_KEEPASS, datei=str(tmp_path / "haupt.kdbx"))
    haupt.speichern()
    q = fremdquellen.konten_quellen(ausser="konto-haupt")[0]
    return datei, q, [_t("A", "anna", "gleich-1", "https://a.example", 0)], haupt


def test_keepass_markieren_und_loeschen(kp_neben):
    from pykeepass import PyKeePass
    datei, q, tresor, haupt = kp_neben
    refs = [e.ref for e in q.lesen(stark, "kp-alt-1")]
    with pytest.raises(fremdquellen.QuelleFehler, match="Haupttresor unbekannt"):
        bereinigen.bereinigen(q, refs, UMGANG_MARKIEREN, "Erledigt", tresor, stark, "kp-alt-1")
    with pytest.raises(fremdquellen.HauptpasswortNoetig):
        bereinigen.bereinigen(q, refs, UMGANG_MARKIEREN, "Erledigt", tresor, stark, haupt=haupt)
    b = bereinigen.bereinigen(q, refs, UMGANG_MARKIEREN, "Erledigt", tresor, stark, "kp-alt-1", haupt=haupt)
    kp = PyKeePass(str(datei), password="kp-alt-1")
    assert b.anzahl == 1 and kp.find_entries(title="A", first=True).group.name == "Erledigt"
    assert kp.find_entries(title="B", first=True).group == kp.root_group
    assert [e.gruppe for e in q.lesen(stark, "kp-alt-1") if e.benutzer == "anna"] == ["Erledigt"]
    b2 = bereinigen.bereinigen(q, refs, UMGANG_MARKIEREN, "Erledigt", tresor, stark, "kp-alt-1", haupt=haupt)
    assert b2.anzahl == 0 and "schon" in b2.text
    b3 = bereinigen.bereinigen(q, refs, UMGANG_LOESCHEN, "", tresor, stark, "kp-alt-1", haupt=haupt)
    kp = PyKeePass(str(datei), password="kp-alt-1")
    assert b3.anzahl == 1 and kp.find_entries(title="A", first=True).group == kp.recyclebin_group
    b3.rueckgaengig()
    assert PyKeePass(str(datei), password="kp-alt-1").find_entries(title="A", first=True).group.name == "Erledigt"


def test_keepass_zusaetze_die_dem_tresor_fehlen(kp_neben):
    """Notiz, Einmalcode, Feld, Anhang: gelöscht wird nur, was der Haupttresor auch hat; Verschieben geht immer."""
    from pykeepass import PyKeePass
    from tresorwart import abgleich, aufraeumen
    datei, q, tresor, haupt = kp_neben
    kp = PyKeePass(str(datei), password="kp-alt-1")
    e = kp.find_entries(title="A", first=True)
    e.notes = "Wiederherstellung 123"
    e.otp = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=a"
    e.set_custom_property("PIN", "4711")
    e.add_attachment(kp.add_binary(b"abc"), "codes.txt")
    kp.save()
    fremd = q.lesen(stark, "kp-alt-1")
    f = next(x for x in fremd if x.benutzer == "anna")
    assert len(f.beiwerk) == 4 and not any("4711" in x or "Wiederherstellung" in x for x in f.beiwerk)
    k = q.klartext(f.ref, "kp-alt-1")                   # beim Übernehmen kommt die Notiz mit
    assert k.notizen == "Wiederherstellung 123" and "JBSWY3DPEHPK3PXP" in k.totp

    def plan():
        funde = [x for x in abgleich.abgleichen(tresor, fremd).funde if x.benutzer == "anna"]
        return aufraeumen.planen(q.schluessel, funde, tresor, lambda _f: False)

    def loeschen():
        return bereinigen.bereinigen(q, [f.ref], UMGANG_LOESCHEN, "", tresor, stark, "kp-alt-1", haupt=haupt).anzahl
    for da in (frozenset(), merkmale("Wiederherstellung 123"), frozenset(list(sorted(f.beiwerk))[1:])):
        tresor[0].beiwerk = da
        assert plan().bleibt == {aufraeumen.MIT_BEIWERK: 1} and loeschen() == 0
    assert bereinigen.bereinigen(q, [f.ref], UMGANG_MARKIEREN, "Erledigt", tresor, stark, "kp-alt-1",
                                 haupt=haupt).anzahl == 1
    tresor[0].beiwerk = merkmale(" Wiederherstellung 123\n", "jbsw y3dp ehpk 3pxp", [("PIN", "4711"), ("mehr", "x")],
                                 anhaenge=[("codes.txt", hashlib.sha256(b"abc").hexdigest())])
    assert plan().doppelt and loeschen() == 1


def test_sicherungen_in_derselben_sekunde():
    a, b = (bereinigen._sicherung_schreiben("x.kdbx", d, "20260101-000000") for d in (b"1", b"2"))
    assert a != b and (Path(a).read_bytes(), Path(b).read_bytes()) == (b"1", b"2")


def test_einmalcodes_und_zusatzfelder_vergleichen():
    from tresorwart.keepass import einmalcode

    def t(x):
        return merkmale(totp=x)
    g = "JBSWY3DPEHPK3PXP"
    assert t(g) == t(f"otpauth://totp/a?secret={g}&digits=6&period=30&algorithm=SHA1") == t("jbsw y3dp ehpk 3pxp")
    assert t(f"steam://{g}") == t(f"otpauth://totp/a?secret={g}&encoder=steam") != t(g)
    assert len({t(g), t(f"otpauth://totp/a?secret={g}&digits=8"), t(f"otpauth://totp/a?secret={g}&period=60"),
                t(f"otpauth://totp/a?secret={g}&algorithm=SHA256")}) == 4
    assert t("otpauth://[kaputt?secret=A")                     # nicht lesbar: kein Absturz
    assert merkmale("a\r\nb") == merkmale("a\nb\n") and merkmale("a") != merkmale("b")
    assert merkmale(passkeys=[None]) != merkmale(passkeys=[None])
    assert merkmale(anhaenge=[("a", None)]) != merkmale(anhaenge=[("a", None)])
    def code(otp=None, **felder):
        c, weg = einmalcode(otp, {k.replace("_", " ").replace("0", "-"): v for k, v in felder.items()})
        return t(c), weg
    acht = t(f"otpauth://totp/a?secret={g}&digits=8")
    assert code(TOTP_Seed=g, TOTP_Settings="30;8") == (acht, {"TOTP Seed", "TOTP Settings"})
    assert code(TOTP_Seed=g, TOTP_Settings="30;6")[0] == code(TOTP_Seed=g)[0] == t(g) != acht
    assert code(TOTP_Seed=g, TOTP_Settings="30;S")[0] == t(f"steam://{g}")
    assert code(TimeOtp0Secret0Base32=g, TimeOtp0Algorithm="HMAC-SHA-256")[0] == t(f"otpauth://totp/a?secret={g}&algorithm=SHA256")
    # Hex, Base64 und Text ergeben dasselbe Geheimnis
    roh = b"Hello!\xde\xad\xbe\xef"
    assert code(TimeOtp0Secret0Hex=roh.hex())[0] == code(TimeOtp0Secret0Base64=base64.b64encode(roh).decode())[0] == t(g)
    assert code(TimeOtp0Secret="abc")[0] == t("MFRGG")
    assert code("key=" + g + "&step=30&size=8")[0] == acht               # alte KeePassXC-Schreibweise
    # doppelt gespeichert = erledigt; ein anderes Geheimnis, Zähler-Codes und eigene Felder bleiben Felder
    assert code(g, TOTP_Seed=g)[1] == {"TOTP Seed"}
    assert code(g, TOTP_Seed="MFRGG")[1] == set() == code(g, TOTP_Seed=g, TOTP_Settings="30;8")[1]
    assert einmalcode(None, {"HmacOtp-Secret": "x", "otp-Backup-Codes": "1", "TimeOtp-Secret-Hex": "zz"}) == (None, frozenset())


def test_beiwerk_bitwarden():
    from tresorwart.modell import beiwerk
    item = {"id": "x", "type": 1, "name": "x", "notes": "n", "fields": [{"name": "PIN", "value": "1"}, {"name": "leer", "value": None}],
            "attachments": [{"fileName": "a.txt", "id": "a1"}],
            "login": {"username": "u", "password": "p", "totp": "JBSWY3DPEHPK3PXP", "uris": [{"uri": "https://a.example"}],
                      "fido2Credentials": [{"credentialId": "abc"}]}}
    soll = merkmale("n", "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP", [("PIN", "1")], ["abc"], [("a.txt", "a1")])
    assert beiwerk(item) == soll | merkmale(hosts=["a.example"]) and beiwerk(item, neben=True) == soll and len(soll) == 5
    assert beiwerk({"type": 1, "login": None}) == frozenset()
    zwei = {"type": 1, "login": {"uris": [{"uri": "https://www.a.example"}, {"uri": "https://a.example/x"}, {"uri": "https://b.example"},
                                           {"uri": "https://a.example:8443/admin"}, {"uri": "androidapp://com.example.bank"}]}}
    assert beiwerk(zwei, neben=True) == merkmale(hosts=["b.example", "a.example:8443", "androidapp://com.example.bank"])
    q = fremdquellen.Quelle("bitwarden", "x", "", extra={"profil": "x"})
    assert fremdquellen.items_zu_eintraegen(q, [item], stark)[0].beiwerk == soll


@pytest.mark.skipif(not (shutil.which("gnome-keyring-daemon") and shutil.which("dbus-run-session")),
                    reason="gnome-keyring fehlt")
def test_schluesselbund_bereinigen_isoliert(tmp_path):
    skript = tmp_path / "s.py"
    skript.write_text(f"""
import sys, json
sys.path.insert(0, {str(HIER.parent)!r}); sys.path.insert(0, {str(HIER)!r})
import gi; gi.require_version('Secret', '1')
from gi.repository import Secret
schema = Secret.Schema.new('org.epiphany.FormPassword', Secret.SchemaFlags.NONE,
    {{'uri': Secret.SchemaAttributeType.STRING, 'username': Secret.SchemaAttributeType.STRING}})
for u, pw in (('anna', 'gleich-1'), ('bob', 'nur-hier')):
    Secret.password_store_sync(schema, {{'uri': 'https://' + u + '.example', 'username': u}},
        Secret.COLLECTION_DEFAULT, u, pw, None)
from tresorwart import fremdquellen, bereinigen
from tresorwart.einstellungen import UMGANG_LOESCHEN
from test_fremdquellen import _t, stark
q = fremdquellen.Quelle('schluesselbund', 'GNOME-Schlüsselbund')
refs = [e.ref for e in q.lesen(stark)]
b = bereinigen.bereinigen(q, refs, UMGANG_LOESCHEN, '', [_t('A', 'anna', 'gleich-1', 'https://anna.example', 0)], stark)
print(json.dumps([b.anzahl, sorted(e.benutzer for e in q.lesen(stark)), bool(b.sicherung)]))
""")
    heim = tmp_path / "heim"
    heim.mkdir()
    umg = {"HOME": str(heim), "XDG_DATA_HOME": str(heim / "d"), "XDG_RUNTIME_DIR": str(tmp_path),
           "PATH": os.environ["PATH"], "LANGUAGE": "de"}
    r = subprocess.run(["dbus-run-session", "--", "sh", "-c",
                        f"printf 'test' | gnome-keyring-daemon --unlock --components=secrets >/dev/null; "
                        f"{sys.executable} {skript}"], env=umg, capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        pytest.skip(f"isolierter Schlüsselbund startet nicht: {r.stderr[-300:]}")
    assert json.loads(r.stdout.strip().splitlines()[-1]) == [1, ["bob"], True]


def test_gleicher_tresor_ist_nie_nebenspeicher(kp_neben, tmp_path):
    from tresorwart import einstellungen as E
    datei, q, tresor, haupt = kp_neben
    os.symlink(datei, tmp_path / "verknuepft.kdbx")
    zwilling = E.Profil(name="zwilling", art=E.ART_KEEPASS, datei=str(tmp_path / "verknuepft.kdbx"))
    zwilling.speichern()
    assert [x.extra["profil"] for x in fremdquellen.konten_quellen(ausser="zwilling")] == ["konto-haupt"]
    refs = [e.ref for e in q.lesen(stark, "kp-alt-1")]
    with pytest.raises(fremdquellen.QuelleFehler, match="derselbe Tresor"):
        bereinigen.bereinigen(q, refs, UMGANG_LOESCHEN, "", tresor, stark, "kp-alt-1", haupt=zwilling)
    a = E.Profil(name="a", server="https://VW.example/", email="X@y.de")
    assert E.gleicher_speicher(a, E.Profil(name="b", server="https://vw.example", email="x@y.de"))
    assert not E.gleicher_speicher(a, E.Profil(name="c", server="https://vw.example", email="z@y.de"))


def test_geschuetzt_und_strenges_veraltet():
    from tresorwart import abgleich
    q = fremdquellen.Quelle("bitwarden", "B", extra={"profil": "x"})
    from tests.test_fremdquellen import _f
    def fe(ref, uri, user, pw, tage, loeschbar=True):
        e = _f(uri, user, pw, tage, quelle="B")
        e.quelle_id, e.ref, e.loeschbar = q.schluessel, ref, loeschbar
        return e
    tresor = [_t("T1", "anna", "pw-1", "https://mail.uni.de", 100), _t("T2", "bob", "neu", "https://mail.uni.de", 100)]
    fremd = [fe("geteilt", "https://mail.uni.de", "anna", "pw-1", 0, loeschbar=False),
             fe("leer", "https://mail.uni.de", "", "alt", 0),          # ohne Benutzer: nie „veraltet“
             fe("anderer-host", "https://portal.uni.de", "bob", "alt", 0),
             fe("ok", "https://mail.uni.de", "bob", "alt", 0),
             fe("T1", "https://mail.uni.de", "anna", "pw-1", 0)]      # derselbe Eintrag wie im Tresor
    refs = [e.ref for e in fremd]
    assert bereinigen._erlaubte_refs(q, fremd, tresor, refs, True) == {"ok"}
    assert bereinigen._erlaubte_refs(q, fremd, tresor, refs, False) == set()


def test_browser_laeuft_erkennung(tmp_path, monkeypatch):
    import socket
    import subprocess
    import sys
    from tresorwart import bereinigen as B
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("SNAP", raising=False)
    # Chromium-Sperre eines anderen Rechners (geteiltes /home): als laufend werten
    link = tmp_path / "SingletonLock"
    os.symlink("anderer-rechner-1", link)
    assert B._sperre_aktiv(link)
    os.unlink(link)
    os.symlink(f"{socket.gethostname()}-999999999", link)               # eigener Rechner, PID weg: alt
    assert not B._sperre_aktiv(link)
    # Firefox: .parentlock von einem anderen Prozess per fcntl gehalten
    prof = tmp_path / "ff"
    prof.mkdir()
    (prof / ".parentlock").write_bytes(b"")
    assert not B._firefox_parentlock_gehalten(prof)
    halter = subprocess.Popen([sys.executable, "-c", (
        "import fcntl,os,sys,time; fd=os.open(sys.argv[1], os.O_RDWR); fcntl.lockf(fd, fcntl.LOCK_EX);"
        "print('ok', flush=True); time.sleep(30)"), str(prof / ".parentlock")], stdout=subprocess.PIPE, text=True)
    try:
        assert halter.stdout.readline().strip() == "ok"
        assert B._firefox_parentlock_gehalten(prof)
        assert B.laeuft(fremdquellen.Quelle("firefox", "t", str(prof)))
    finally:
        halter.kill()
        halter.wait()
    assert not B._firefox_parentlock_gehalten(prof)


def test_alte_sicherungen_werden_geloescht(tmp_path, monkeypatch):
    import time
    from tresorwart import bereinigen as B
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    neu = Path(B._sicherung_schreiben("neu.json", b"x"))
    alt = B._sicherungsordner() / "20200101-000000-alt.json"
    alt.write_bytes(b"y")
    os.utime(alt, (time.time() - 40 * 86400,) * 2)
    fremd = tmp_path / "fremd"
    fremd.write_bytes(b"z")
    os.utime(fremd, (time.time() - 40 * 86400,) * 2)
    os.symlink(fremd, B._sicherungsordner() / "link")
    ordner = B._sicherungsordner() / "20200101-000000-schluesselbund"
    ordner.mkdir()
    (ordner / "login.keyring").write_bytes(b"k")
    os.utime(ordner, (time.time() - 40 * 86400,) * 2)
    assert B.alte_sicherungen_loeschen() == 2
    assert neu.exists() and not alt.exists() and not ordner.exists() and fremd.exists()


def test_chromium_zeile_zwischendurch_geaendert_bleibt(tmp_path, monkeypatch):
    """Ändert der Nutzer das Passwort zwischen Lesen und Löschen, bleibt der Zugang stehen."""
    prof, q, tresor = _chromium(tmp_path)
    alle = [e.ref for e in q.lesen(stark)]
    echt = bereinigen._erlaubte_refs

    def danach_geaendert(*a, **k):
        ok = echt(*a, **k)
        con = sqlite3.connect(prof / "Login Data")
        con.execute("UPDATE logins SET password_value = ? WHERE username_value = 'anna'",
                    (_chromium_wert("ganz-neu", b"v10", b"peanuts"),))
        con.commit()
        con.close()
        return ok
    monkeypatch.setattr(bereinigen, "_erlaubte_refs", danach_geaendert)
    b = bereinigen.bereinigen(q, alle, UMGANG_LOESCHEN, "", tresor, stark)
    assert b.anzahl == 0 and _zeilen(prof)[0] == ["anna", "bob", "cleo"]
