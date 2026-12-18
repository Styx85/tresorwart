"""Lesen fremder Speicher – nur mit erfundenen Profilen."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tresorwart import abgleich, fremdquellen, modell
from tresorwart.modell import sha1_hex

HIER = Path(__file__).parent


def stark(pw, hinweise):
    return 4 if len(pw) > 12 else 1


# ------------------------------------------------------------------ Chromium
def _chromium_wert(text: str, praefix: bytes, passwort: bytes) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    k = fremdquellen._chromium_schluessel(passwort)
    p = padding.PKCS7(128).padder()
    daten = p.update(text.encode()) + p.finalize()
    v = Cipher(algorithms.AES(k), modes.CBC(b" " * 16)).encryptor()
    return praefix + v.update(daten) + v.finalize()


def _chromium_profil(ordner: Path, zeilen):
    ordner.mkdir(parents=True)
    con = sqlite3.connect(ordner / "Login Data")
    con.execute("CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, "
                "date_created INTEGER, date_password_modified INTEGER, blacklisted_by_user INTEGER)")
    con.executemany("INSERT INTO logins VALUES (?,?,?,?,?,?)", zeilen)
    con.commit()
    con.close()


def _webkit(dt):
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000)


def test_chromium_v10_v11_und_nie_speichern(tmp_path):
    t = datetime(2025, 3, 1, tzinfo=timezone.utc)
    prof = tmp_path / ".config/chromium/Default"
    _chromium_profil(prof, [
        ("https://a.example/login", "anna", _chromium_wert("Sommer2019!", b"v10", b"peanuts"), 0, _webkit(t), 0),
        ("https://b.example/", "bob", _chromium_wert("lang-und-sicher-42", b"v11", b"schluessel"), _webkit(t), 0, 0),
        ("https://nie.example/", "", b"", 0, 0, 1),
    ])
    (tmp_path / ".config/chromium/Local State").write_text(
        json.dumps({"profile": {"info_cache": {"Default": {"name": "Person 1"}}}}))
    vorher = (prof / "Login Data").read_bytes()
    quellen = fremdquellen.finden(tmp_path)
    q = next(q for q in quellen if q.art == "chromium")
    assert q.name == "Chromium (Person 1)" and q.app == "chromium"
    es = fremdquellen.chromium_lesen(q, stark, v11_passwort=lambda app: b"schluessel")
    assert all(e.ref.startswith("Login Data#") and e.quelle_id == q.schluessel for e in es)
    assert {(e.host, e.benutzer, e.pw_sha1) for e in es} == {
        ("a.example", "anna", sha1_hex("Sommer2019!")), ("b.example", "bob", sha1_hex("lang-und-sicher-42"))}
    a = next(e for e in es if e.benutzer == "anna")
    assert a.geaendert == t and a.staerke == 1
    assert (prof / "Login Data").read_bytes() == vorher                    # Original unberührt
    # ohne Schlüssel aus dem Schlüsselbund: v10 trotzdem lesen, Rest als Hinweis
    es = fremdquellen.chromium_lesen(q, stark, v11_passwort=lambda app: None)
    assert [e.benutzer for e in es] == ["anna"] and "Schlüsselbund" in q.extra["hinweis"]
    # abgebrochen (gesperrt) → gar nicht erst lesen
    ab = fremdquellen.Abbruch()
    ab.abbrechen()
    with pytest.raises(fremdquellen.QuelleFehler, match="abgebrochen"):
        q.lesen(stark, abbruch=ab)


def test_reste_entfernen(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    alt = tmp_path / "tresorwart-alt"
    alt.mkdir()
    (alt / "key4.db").write_bytes(b"x")
    os.utime(alt, (0, 0))
    neu = Path(fremdquellen._privates_verzeichnis())
    fremd = tmp_path / "anderes"
    fremd.mkdir()
    os.utime(fremd, (0, 0))
    fremdquellen.reste_entfernen()
    assert not alt.exists() and neu.exists() and fremd.exists()
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    with pytest.raises(fremdquellen.QuelleFehler):          # nie nach /tmp ausweichen
        fremdquellen._privates_verzeichnis()


# ------------------------------------------------------------------ Firefox
def _firefox_profil(basis: Path, hp: str, eintraege):
    prof = basis / ".mozilla/firefox/abcd.default-release"
    subprocess.run([sys.executable, str(HIER / "firefox_profil_bauen.py"), str(prof), hp],
                   input=json.dumps(eintraege), text=True, check=True)
    (basis / ".mozilla/firefox/profiles.ini").write_text(
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=abcd.default-release\n")
    return prof


nss_da = pytest.mark.skipif(not shutil.which("certutil"), reason="certutil (nss) fehlt")


@nss_da
def test_firefox_ohne_hauptpasswort(tmp_path):
    ms = int(datetime(2024, 6, 1, tzinfo=timezone.utc).timestamp() * 1000)
    _firefox_profil(tmp_path, "", [{"uri": "https://shop.example", "benutzer": "anna", "passwort": "Sommer2019!",
                                    "geaendert_ms": ms}])
    # fremde PKCS#11-Module im Profil werden nicht geladen
    prof = tmp_path / ".mozilla/firefox/abcd.default-release"
    (prof / "pkcs11.txt").write_text("library=/nicht/da/boese.so\nname=Boese\n")
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "firefox")
    assert q.name == "Firefox (default-release)"
    es = q.lesen(stark)
    assert len(es) == 1 and es[0].host == "shop.example" and es[0].pw_sha1 == sha1_hex("Sommer2019!")
    assert es[0].ref and es[0].quelle_id == q.schluessel
    assert es[0].geaendert == datetime(2024, 6, 1, tzinfo=timezone.utc)


@nss_da
def test_firefox_mit_hauptpasswort(tmp_path):
    prof = _firefox_profil(tmp_path, "Haupt-Test-1", [{"uri": "https://x.example", "benutzer": "u",
                                                        "passwort": "pw-x-123456789", "geaendert_ms": None}])
    vorher = (prof / "key4.db").read_bytes(), (prof / "logins.json").read_bytes()
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "firefox")
    with pytest.raises(fremdquellen.HauptpasswortNoetig, match="nötig"):
        q.lesen(stark)
    with pytest.raises(fremdquellen.HauptpasswortNoetig, match="falsch"):
        q.lesen(stark, "falsch")
    es = q.lesen(stark, "Haupt-Test-1")
    assert [e.pw_sha1 for e in es] == [sha1_hex("pw-x-123456789")]
    assert ((prof / "key4.db").read_bytes(), (prof / "logins.json").read_bytes()) == vorher


# ------------------------------------------------------------------ Schlüsselbund
def test_schluesselbund_eintraege_einordnen():
    jetzt = datetime.now(timezone.utc)
    web = fremdquellen.als_schluesselbund_eintrag(
        "Passwort für anna auf forum.example", {"xdg:schema": "org.epiphany.FormPassword",
                                                 "uri": "https://forum.example", "username": "anna"},
        "geheim123", jetzt, stark)
    assert web.host == "forum.example" and web.benutzer == "anna"
    netz = fremdquellen.als_schluesselbund_eintrag(
        "nas", {"xdg:schema": "org.gnome.keyring.NetworkPassword", "server": "nas.local", "protocol": "smb",
                "user": "x"}, "pw", jetzt, stark)
    assert netz.uri == "smb://nas.local"
    ohne = fremdquellen.als_schluesselbund_eintrag("Mein Programm", {"xdg:schema": "x.y"}, "pw", jetzt, stark)
    assert ohne.uri == "" and ohne.anzeige == "Mein Programm"
    prog = fremdquellen.als_schluesselbund_eintrag("App", {"service": "com.example.app"}, "pw", jetzt, stark)
    assert prog.uri == ""                                   # Programmname ist keine Webadresse
    for label, attrs in (("Chromium Safe Storage", {"application": "chromium"}),
                         ("x", {"xdg:schema": "chrome_libsecret_os_crypt_password_v2"})):
        assert fremdquellen.als_schluesselbund_eintrag(label, attrs, "k", jetzt, stark) is None
    assert fremdquellen.als_schluesselbund_eintrag("bin", {}, None, jetzt, stark) is None


@pytest.mark.skipif(not (shutil.which("gnome-keyring-daemon") and shutil.which("dbus-run-session")),
                    reason="gnome-keyring fehlt")
def test_schluesselbund_echt_isoliert(tmp_path):
    """Eigener D-Bus und eigener Schlüsselbund in tmp – der echte Schlüsselbund bleibt unberührt."""
    skript = tmp_path / "s.py"
    skript.write_text(f"""
import sys, json
sys.path.insert(0, {str(HIER.parent)!r})
import gi; gi.require_version('Secret', '1')
from gi.repository import Secret
schema = Secret.Schema.new('org.epiphany.FormPassword', Secret.SchemaFlags.NONE,
    {{'uri': Secret.SchemaAttributeType.STRING, 'username': Secret.SchemaAttributeType.STRING}})
Secret.password_store_sync(schema, {{'uri': 'https://forum.example', 'username': 'anna'}},
    Secret.COLLECTION_DEFAULT, 'Forum', 'Sommer2019!', None)
from tresorwart import fremdquellen
es = fremdquellen.schluesselbund_lesen(lambda pw, h: 1)
print(json.dumps([[e.host, e.benutzer, e.pw_sha1] for e in es]))
""")
    heim = tmp_path / "heim"
    heim.mkdir()
    umg = {"HOME": str(heim), "XDG_DATA_HOME": str(heim / "d"), "XDG_RUNTIME_DIR": str(tmp_path),
           "PATH": os.environ["PATH"], "LANGUAGE": "de"}
    r = subprocess.run(["dbus-run-session", "--", "sh", "-c",
                        f"printf 'test' | gnome-keyring-daemon --unlock --components=secrets >/dev/null; "
                        f"{sys.executable} {skript}"], env=umg, capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        pytest.skip(f"isolierter Schlüsselbund startet nicht: {r.stderr[-200:]}")
    funde = json.loads(r.stdout.strip().splitlines()[-1])
    assert ["forum.example", "anna", sha1_hex("Sommer2019!")] in funde


# ------------------------------------------------------------------ Abgleich
def _t(name, user, pw, uri, tage):
    return modell.aus_bw_item({"type": 1, "id": name, "name": name, "login": {
        "username": user, "password": pw, "uris": [{"uri": uri}],
        "passwordRevisionDate": (datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(days=tage)).isoformat()}},
        stark)


def _f(uri, user, pw, tage, quelle="Firefox (x)"):
    return fremdquellen.FremdEintrag(quelle, uri, user, sha1_hex(pw) if pw else None, 1,
                                     datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(days=tage))


def test_abgleich_kategorien_und_dubletten():
    tresor = [_t("Bank", "anna", "alt-pw", "https://bank.example", 10),
              _t("Mail", "anna", "mail-pw", "https://mail.example", 10),
              _t("Shop", "anna", "shop-pw", "https://www.shop.example", 50),
              _t("Shop 2", "Anna", "shop-pw", "https://shop.example/login", 5)]
    fremd = [_f("https://login.bank.example", "anna", "neu-pw", 20),            # neuer
             _f("https://mail.example", "anna", "mail-pw", 1),                  # gleich
             _f("https://mail.example", "anna", "mail-pw", 3, "Chromium (y)"),  # gleich, zusammengefasst
             _f("https://shop.example", "anna", "uralt", 1),                     # abweichend (älter)
             _f("https://neu.example", "anna", "x", 1),                          # fehlt
             _f("https://mail.example", "bob", "y", 1),                          # fehlt (anderer Benutzer)
             _f("", "x", "z", 1),                                                # ohne Adresse
             _f("https://leer.example", "x", "", 1)]                             # ohne Passwort
    erg = abgleich.abgleichen(tresor, fremd)
    kat = {(f.anzeige, f.benutzer): f.kategorie for f in erg.funde}
    assert kat[("login.bank.example", "anna")] == abgleich.NEUER
    assert kat[("mail.example", "anna")] == abgleich.GLEICH
    assert kat[("shop.example", "anna")] == abgleich.ABWEICHEND
    assert kat[("neu.example", "anna")] == abgleich.FEHLT
    assert kat[("mail.example", "bob")] == abgleich.FEHLT
    assert kat[("(ohne Adresse)", "x")] == abgleich.OHNE_ADRESSE
    gleich = erg.von(abgleich.GLEICH)[0]
    assert gleich.quellen == ["Firefox (x)", "Chromium (y)"] and gleich.tresor_ids == ["Mail"]
    assert erg.ohne_passwort == 1
    assert [(d.domain, sorted(d.tresor_ids), d.gleiches_passwort) for d in erg.dubletten] == [
        ("shop.example", ["Shop", "Shop 2"], True)]
    assert erg.funde[0].kategorie == abgleich.FEHLT                            # Reihenfolge nach Dringlichkeit


# ------------------------------------------------------------------ Haupttresor und Umgang
def test_allgemein_haupttresor_und_nebenspeicher(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from tresorwart import einstellungen as E
    a = E.Allgemein.laden()
    assert a.haupttresor == "" and a.neben("firefox:/x").umgang == E.UMGANG_STEHEN
    a.haupttresor = "konto-abc"
    a.neben_setzen("keepass:/k.kdbx", E.Nebenspeicher(E.UMGANG_MARKIEREN, "Erledigt"))
    b = E.Allgemein.laden()
    assert b.haupttresor == "konto-abc"
    assert b.neben("keepass:/k.kdbx") == E.Nebenspeicher(E.UMGANG_MARKIEREN, "Erledigt")
    b.nebenspeicher["kaputt"] = {"umgang": "unsinn"}
    assert b.neben("kaputt").umgang == E.UMGANG_STEHEN
    assert "Erledigt" in E.Allgemein.pfad().read_text() and "pw" not in E.Allgemein.pfad().read_text()


def test_keepass_als_nebenspeicher(tmp_path, monkeypatch):
    pykeepass = pytest.importorskip("pykeepass")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    from tresorwart import einstellungen as E
    kdbx = tmp_path / "alt.kdbx"
    kp = pykeepass.create_database(str(kdbx), password="kp-test-1")
    e = kp.add_entry(kp.root_group, "Forum", "maxi", "123456", url="forum.example.org")
    kp.save()
    for name, art in (("konto-kp", E.ART_KEEPASS), ("konto-vw", E.ART_BITWARDEN)):
        p = E.Profil(name=name, art=art, datei=str(kdbx) if art == E.ART_KEEPASS else "")
        p.speichern()
    qs = [q for q in fremdquellen.konten_quellen(ausser="konto-vw")]
    assert [q.art for q in qs] == ["keepass"] and qs[0].extra["profil"] == "konto-kp"
    assert [(q.art, q.extra["profil"]) for q in fremdquellen.konten_quellen(ausser="konto-kp")] == [("bitwarden", "konto-vw")]
    with pytest.raises(fremdquellen.HauptpasswortNoetig, match="nötig"):
        qs[0].lesen(stark)
    with pytest.raises(fremdquellen.HauptpasswortNoetig, match="falsch"):
        qs[0].lesen(stark, "falsch")
    es = qs[0].lesen(stark, "kp-test-1")
    assert [(x.host, x.benutzer, x.pw_sha1, x.name, x.ref) for x in es] == [
        ("forum.example.org", "maxi", sha1_hex("123456"), "Forum", str(e.uuid))]
    assert es[0].quelle_id == qs[0].schluessel


def test_fundstellen_und_ignorieren():
    a = _f("https://neu.example", "anna", "x", 1)
    a.quelle_id, a.ref = "firefox:/p", "guid-1"
    b = _f("https://neu.example", "anna", "x", 2, "Chromium (y)")
    b.quelle_id, b.ref = "chromium:/c", "Login Data#7"
    erg = abgleich.abgleichen([], [a, b])
    f = erg.funde[0]
    assert f.fundstellen == [("firefox:/p", "guid-1"), ("chromium:/c", "Login Data#7")]
    assert f.ignorier_text == f"fehlt|neu.example|anna|{sha1_hex('x')}"


def test_ignorieren_hmac_und_rechte(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    from tresorwart import einstellungen as E
    a = E.Allgemein.laden()
    k = a.ignorier_schluessel("fehlt|neu.example|anna|X")
    assert k == E.Allgemein.laden().ignorier_schluessel("fehlt|neu.example|anna|X")      # stabil
    import hashlib
    assert k != hashlib.sha256(b"fehlt|neu.example|anna|X").hexdigest()[:32]           # nicht erratbar
    a.ignoriert = [k]
    a.speichern()
    assert oct(E.Allgemein.pfad().stat().st_mode & 0o777) == "0o600"
    assert oct((tmp_path / "tresorwart/installationsschluessel").stat().st_mode & 0o777) == "0o600"
    demo = E.Allgemein.laden(fluechtig=True)
    demo.haupttresor = "x"
    demo.speichern()
    assert E.Allgemein.laden().haupttresor == ""                                      # Demo schreibt nichts
    assert demo.ignorier_schluessel("a") != k


def test_artwechsel_raeumt_bw_daten_auf(tmp_path, monkeypatch):
    from tresorwart import einstellungen as E
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "c"))
    monkeypatch.delenv("TRESORWART_BW_DATEN", raising=False)
    p = E.Profil(name="konto-x", server="https://vw.example", email="a@b.de")
    (p.bw_verzeichnis / "sub").mkdir(parents=True)
    (p.bw_verzeichnis / "data.json").write_text("{}")
    andere = E.Profil(name="konto-y")
    andere.bw_verzeichnis.mkdir(parents=True)
    assert p.art_wechseln(E.ART_FIREFOX) is True                       # Reste gemeldet ...
    assert p.bw_verzeichnis.is_dir()                                   # ... aber nichts ohne Rückfrage gelöscht
    assert p.art == E.ART_FIREFOX and not p.server and not p.email
    assert p.bw_reste_hindernis() is None
    p.bw_reste_loeschen()
    assert not p.bw_verzeichnis.exists() and andere.bw_verzeichnis.exists()
    assert p.bw_reste_hindernis() is not None                          # nichts mehr da
    assert p.art_wechseln(E.ART_KEEPASS) is False                      # kein Bitwarden mehr: nichts zu tun
    q = E.Profil(name="konto-z")
    link = q.datenverzeichnis
    link.parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "fremd").mkdir()
    link.mkdir()
    os.symlink(tmp_path / "fremd", link / "bw")                        # Verknüpfung: nie löschen
    assert q.art_wechseln(E.ART_KEEPASS) is False and (tmp_path / "fremd").is_dir()
    with pytest.raises(RuntimeError):
        q.bw_reste_loeschen()
    assert (tmp_path / "fremd").is_dir()
    E.entwicklung_setzen(True)
    try:
        monkeypatch.setenv("TRESORWART_BW_DATEN", str(tmp_path / "testumgebung"))
        (tmp_path / "testumgebung").mkdir()
        t = E.Profil(name="konto-t")
        assert t.art_wechseln(E.ART_KEEPASS) is False and (tmp_path / "testumgebung").is_dir()
        with pytest.raises(RuntimeError):
            t.bw_reste_loeschen()
        assert (tmp_path / "testumgebung").is_dir()
    finally:
        E.entwicklung_setzen(False)


def test_artwechsel_nie_durch_verknuepften_profilordner(tmp_path, monkeypatch):
    from tresorwart import einstellungen as E
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    monkeypatch.delenv("TRESORWART_BW_DATEN", raising=False)
    p = E.Profil(name="konto-v")
    ziel = tmp_path / "woanders"
    (ziel / "bw").mkdir(parents=True)
    p.datenverzeichnis.parent.mkdir(parents=True)
    os.symlink(ziel, p.datenverzeichnis)
    assert p.art_wechseln(E.ART_KEEPASS) is False and (ziel / "bw").is_dir()
    with pytest.raises(RuntimeError):
        p.bw_reste_loeschen()
    assert (ziel / "bw").is_dir()


def test_artwechsel_bw_kopie_noch_angemeldet_oder_in_benutzung(tmp_path, monkeypatch):
    import json
    import subprocess
    import sys
    from tresorwart import einstellungen as E
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    monkeypatch.delenv("TRESORWART_BW_DATEN", raising=False)
    p = E.Profil(name="konto-w", server="https://vw.example", email="a@b.de")
    d = p.bw_verzeichnis
    d.mkdir(parents=True)
    (d / "data.json").write_text(json.dumps({"global_account_activeAccountId": "abc"}))
    assert p.art_wechseln(E.ART_KEEPASS) is True
    assert "angemeldet" in p.bw_reste_hindernis()
    with pytest.raises(RuntimeError):
        p.bw_reste_loeschen()
    assert d.is_dir()
    (d / "data.json").write_text(json.dumps({"global_account_activeAccountId": None,
                                             "user_x_token_accessToken": "t"}))
    assert "angemeldet" in p.bw_reste_hindernis()
    (d / "data.json").write_text(json.dumps({"global_account_activeAccountId": None,   # so sieht bw nach
                                             "user_x_token_refreshToken": "t"}))      # logout aus
    assert p.bw_reste_hindernis() is None
    (d / "data.json").write_text("{kaputt")
    assert "nicht lesen" in p.bw_reste_hindernis()
    (d / "data.json").write_text(json.dumps({"global_account_activeAccountId": None}))
    assert p.bw_reste_hindernis() is None
    # ein laufender bw-Prozess (Sync/Schreiben) mit diesem Datenverzeichnis: nichts löschen
    env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=str(d))
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], env=env)
    try:
        assert "Prozess" in (p.bw_reste_hindernis() or "")
        with pytest.raises(RuntimeError):
            p.bw_reste_loeschen()
        assert d.is_dir()
    finally:
        proc.kill()
        proc.wait()
    p.bw_reste_loeschen()
    assert not d.exists()


def test_bw_kopie_nie_solange_bitwarden_und_entfernen_respektiert_sperre(tmp_path, monkeypatch):
    import json
    from tresorwart import einstellungen as E
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "c"))
    monkeypatch.delenv("TRESORWART_BW_DATEN", raising=False)
    b = E.Profil(name="konto-b", server="https://vw.example", email="a@b.de")
    b.bw_verzeichnis.mkdir(parents=True)
    with pytest.raises(RuntimeError):                                  # noch Bitwarden: nie
        b.bw_reste_loeschen()
    assert b.bw_verzeichnis.is_dir()
    # KeePass-Konto mit angemeldeter Rest-Kopie: „Konto entfernen“ löscht gar nichts
    k = E.Profil(name="konto-k", server="https://vw.example", email="a@b.de")
    k.bw_verzeichnis.mkdir(parents=True)
    (k.bw_verzeichnis / "data.json").write_text(json.dumps({"global_account_activeAccountId": "x"}))
    k.art_wechseln(E.ART_KEEPASS)
    k.speichern()
    with pytest.raises(RuntimeError):
        k.entfernen()
    assert k.bw_verzeichnis.is_dir() and E.Profil.pfad(k.name).exists()
    (k.bw_verzeichnis / "data.json").write_text(json.dumps({"global_account_activeAccountId": None}))
    k.entfernen()
    assert not k.datenverzeichnis.exists() and not E.Profil.pfad(k.name).exists()


def test_entfernen_prueft_eigene_bw_kopie_auch_bei_umlenkung(tmp_path, monkeypatch):
    import json
    from tresorwart import einstellungen as E
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "c"))
    E.entwicklung_setzen(True)
    try:
        monkeypatch.setenv("TRESORWART_BW_DATEN", str(tmp_path / "testumgebung"))
        k = E.Profil(name="konto-u", art=E.ART_KEEPASS)
        eigen = k.datenverzeichnis / "bw"
        eigen.mkdir(parents=True)
        (eigen / "data.json").write_text(json.dumps({"global_account_activeAccountId": "x"}))
        k.speichern()
        with pytest.raises(RuntimeError):
            k.entfernen()
        assert eigen.is_dir()
    finally:
        E.entwicklung_setzen(False)
