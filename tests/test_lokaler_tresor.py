"""Browser und Schlüsselbund als Haupttresor: lesen, schreiben, Rückgängig – nur erfundene Daten."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys

import pytest

from tresorwart import einstellungen as E
from tresorwart import fremdquellen, lokaler_tresor, modell
from tresorwart.bwclient import BwFehler
from tresorwart.schreiben import Uebernahme, ziel_fuer
from tests.test_fremdquellen import HIER, _chromium_wert, _firefox_profil, nss_da, stark


@pytest.fixture(autouse=True)
def eigene_daten(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "daten"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    # nie den echten Schlüsselbund fragen
    monkeypatch.setattr(fremdquellen, "_chromium_v11_passwort", lambda app, c=None: None)


def _liste(client):
    return {(e.benutzer, e.pw_sha1) for e in modell.aus_bw_liste(client.eintraege(), stark)}


@nss_da
def test_firefox_als_haupttresor(tmp_path):
    prof = _firefox_profil(tmp_path, "Haupt-T-1", [
        {"uri": "https://alt.example", "benutzer": "anna", "passwort": "alt-pw-1", "geaendert_ms": None}])
    c = lokaler_tresor.LokalClient(E.ART_FIREFOX, str(prof), name="Firefox (t)")
    with pytest.raises(BwFehler, match="nötig"):
        c.entsperren("")
    with pytest.raises(BwFehler, match="falsch"):
        c.entsperren("falsch")
    c.entsperren("Haupt-T-1")
    assert _liste(c) == {("anna", modell.sha1_hex("alt-pw-1"))}
    items = c.eintraege()
    assert all(i["login"]["password"] is None for i in items)          # Firefox: kein Klartext im Hauptprozess
    ziel = ziel_fuer(c)
    assert not ziel.kann_zusammenfuehren
    vorher = (prof / "logins.json").read_bytes()
    with pytest.raises(BwFehler, match="Webadressen"):
        ziel.uebernehmen(Uebernahme("x", "bob", "pw", ["androidapp://x"]))
    a1 = ziel.uebernehmen(Uebernahme("Neu", "bob", "Neu-Pw-77!", ["https://neu.example/login?x=1"]))
    q = fremdquellen.Quelle("firefox", "t", str(prof))
    k = q.klartext(a1.neu_id, "Haupt-T-1")
    assert (k.benutzer, k.passwort, k.uris) == ("bob", "Neu-Pw-77!", ["https://neu.example"])
    alt_guid = next(i["id"] for i in items)
    zwischen = (prof / "logins.json").read_bytes()
    with pytest.raises(BwFehler, match="inzwischen geändert"):
        ziel.passwort_ersetzen(alt_guid, "Ersetzt-Pw-88!", erwartet_sha1=modell.sha1_hex("anders"))
    assert (prof / "logins.json").read_bytes() == zwischen
    ziel.passwort_ersetzen(alt_guid, "Ersetzt-Pw-88!", erwartet_sha1=modell.sha1_hex("alt-pw-1"))
    assert _liste(c) == {("anna", modell.sha1_hex("Ersetzt-Pw-88!")), ("bob", modell.sha1_hex("Neu-Pw-77!"))}
    daten = json.loads((prof / "logins.json").read_text())
    assert daten["nextId"] == 3 and len({lg.get("guid") or lg["id"] for lg in daten["logins"]}) == 2
    os.symlink(f"127.0.0.1:+{os.getpid()}", prof / "lock")
    with pytest.raises(BwFehler, match="schließen"):
        ziel.passwort_ersetzen(alt_guid, "x")
    with pytest.raises(BwFehler, match="schließen"):
        ziel.rueckgaengig()
    os.unlink(prof / "lock")
    ziel.rueckgaengig()
    ziel.rueckgaengig()
    assert (prof / "logins.json").read_bytes() == vorher
    c.sperren()
    with pytest.raises(BwFehler, match="gesperrt"):
        c.eintraege()


def _chrome_profil(ordner):
    """Schema wie bei Chrome (Ausschnitt): NOT-NULL-Spalten und UNIQUE wie im Original."""
    ordner.mkdir(parents=True)
    con = sqlite3.connect(ordner / "Login Data")
    con.execute("""CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR,
        username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB,
        submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL,
        blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER,
        times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR,
        skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB,
        id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0,
        moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0,
        sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, sharing_notification_displayed
        INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR,
        date_last_filled INTEGER NOT NULL DEFAULT 0, actor_login_approved INTEGER NOT NULL DEFAULT 0,
        UNIQUE (origin_url, username_element, username_value, password_element, signon_realm))""")
    con.execute("INSERT INTO logins (origin_url, username_value, password_value, signon_realm, date_created, "
                "blacklisted_by_user, scheme) VALUES (?,?,?,?,1,0,0)",
                ("https://alt.example/", "anna", _chromium_wert("alt-pw-1", b"v10", b"peanuts"), "https://alt.example/"))
    con.commit()
    con.close()


def test_chromium_als_haupttresor(tmp_path):
    prof = tmp_path / ".config/chromium/Default"
    _chrome_profil(prof)
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium", "Chromium (t)")
    c.entsperren("")
    assert _liste(c) == {("anna", modell.sha1_hex("alt-pw-1"))}
    ziel = ziel_fuer(c)
    vorher = (prof / "Login Data").read_bytes()
    a = ziel.uebernehmen(Uebernahme("Neu", "bob", "Neu-Pw-77!", ["https://neu.example/a"]))
    assert a.neu_id.startswith("Login Data#")
    with pytest.raises(BwFehler, match="schon"):
        ziel.uebernehmen(Uebernahme("Neu", "bob", "anders", ["https://neu.example/b"]))
    assert (prof / "Login Data").read_bytes() != vorher                 # erster Eintrag ist da, zweiter nicht
    ziel.passwort_ersetzen("Login Data#1", "Ersetzt-Pw-88!")
    assert _liste(c) == {("anna", modell.sha1_hex("Ersetzt-Pw-88!")), ("bob", modell.sha1_hex("Neu-Pw-77!"))}
    con = sqlite3.connect(prof / "Login Data")
    assert con.execute("SELECT signon_realm, date_password_modified > 0 FROM logins WHERE username_value='bob'"
                       ).fetchone() == ("https://neu.example/", 1)
    con.close()
    os.symlink(f"rechner-{os.getpid()}", prof.parent / "SingletonLock")
    with pytest.raises(BwFehler, match="schließen"):
        ziel.uebernehmen(Uebernahme("x", "c", "pw", ["https://x.example"]))
    os.unlink(prof.parent / "SingletonLock")
    ziel.rueckgaengig()
    ziel.rueckgaengig()
    assert _liste(c) == {("anna", modell.sha1_hex("alt-pw-1"))}


def test_chromium_v11_schluessel(tmp_path, monkeypatch):
    prof = tmp_path / "p"
    _chrome_profil(prof)
    con = sqlite3.connect(prof / "Login Data")
    con.execute("UPDATE logins SET password_value = ?", (_chromium_wert("alt-pw-1", b"v11", b"geheim"),))
    con.commit()
    con.close()
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium")
    ziel = ziel_fuer(c)
    monkeypatch.setattr(fremdquellen, "_chromium_v11_passwort", lambda app, c=None: b"geheim")
    c.entsperren("")
    ziel.uebernehmen(Uebernahme("Neu", "bob", "Neu-Pw-77!", ["https://neu.example"]))
    con = sqlite3.connect(prof / "Login Data")
    assert {bytes(r[0])[:3] for r in con.execute("SELECT password_value FROM logins")} == {b"v11"}
    con.close()
    monkeypatch.setattr(fremdquellen, "_chromium_v11_passwort", lambda app, c=None: None)
    with pytest.raises(BwFehler, match="Schlüsselbund"):
        ziel.uebernehmen(Uebernahme("x", "c", "pw", ["https://x.example"]))



def test_chromium_nie_mit_festem_schluessel_ohne_beleg(tmp_path, monkeypatch):
    """Leere Datenbank und kein Browser-Schlüssel im Schlüsselbund: nichts schreiben (v10 mit
    „peanuts“ wäre praktisch Klartext). Leere Datenbank mit Schlüssel: v11. Nur v10-Einträge:
    der Browser läuft ohne Schlüsselbund – dann v10, sonst könnte er die neuen nicht lesen."""
    prof = tmp_path / "p"
    _chrome_profil(prof)
    con = sqlite3.connect(prof / "Login Data")
    con.execute("DELETE FROM logins")
    con.commit()
    con.close()
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium")
    ziel = ziel_fuer(c)
    monkeypatch.setattr(fremdquellen, "_chromium_v11_passwort", lambda app, c=None: None)
    c.entsperren("")
    with pytest.raises(BwFehler, match="nichts gespeichert"):
        ziel.uebernehmen(Uebernahme("x", "c", "pw", ["https://x.example"]))
    con = sqlite3.connect(prof / "Login Data")
    assert con.execute("SELECT count(*) FROM logins").fetchone() == (0,)
    con.close()
    monkeypatch.setattr(fremdquellen, "_chromium_v11_passwort", lambda app, c=None: b"geheim")
    ziel.uebernehmen(Uebernahme("Neu", "bob", "Neu-Pw-77!", ["https://neu.example"]))
    con = sqlite3.connect(prof / "Login Data")
    assert con.execute("SELECT substr(password_value,1,3) FROM logins WHERE username_value='bob'"
                       ).fetchone() == (b"v11",)
    con.close()
    prof2 = tmp_path / "q"
    _chrome_profil(prof2)                                               # nur alter v10-Eintrag …
    con = sqlite3.connect(prof2 / "Login Data")                         # … und eine „Nie speichern“-Zeile
    con.execute("INSERT INTO logins (origin_url, username_value, password_value, signon_realm, date_created, "
                "blacklisted_by_user, scheme) VALUES ('https://nie.example/', '', X'', 'https://nie.example/', 1, 1, 0)")
    con.commit()
    con.close()
    c2 = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof2), "chromium")
    c2.entsperren("")
    ziel_fuer(c2).uebernehmen(Uebernahme("Neu", "bob", "Neu-Pw-77!", ["https://neu.example"]))
    con = sqlite3.connect(prof2 / "Login Data")
    assert con.execute("SELECT substr(password_value,1,3) FROM logins WHERE username_value='bob'"
                       ).fetchone() == (b"v10",)
    con.close()


def test_sperren_waehrend_entsperren_verwirft(tmp_path, monkeypatch):
    """Bildschirmsperre während eines langsamen Entsperrens: danach bleibt der Tresor zu."""
    prof = tmp_path / "p"
    _chrome_profil(prof)
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium")
    echt = c._lesen

    def langsam(pw):
        c.sperren()                                                     # „Bildschirm gesperrt“ mittendrin
        return echt(pw)
    monkeypatch.setattr(c, "_lesen", langsam)
    with pytest.raises(BwFehler, match="gesperrt"):
        c.entsperren("")
    assert not c.entsperrt and c._hp is None


def test_profil_und_selber_speicher(tmp_path):
    ordner = tmp_path / "ff"
    ordner.mkdir()
    p = E.Profil(name="ff", art=E.ART_FIREFOX, datei=str(ordner))
    assert p.titel == "Firefox (ff)" and "Firefox" in p.untertitel
    os.symlink(ordner, tmp_path / "link")
    assert lokaler_tresor.ist_selber_speicher(fremdquellen.Quelle("firefox", "x", str(tmp_path / "link")), p)
    assert not lokaler_tresor.ist_selber_speicher(fremdquellen.Quelle("chromium", "x", str(ordner)), p)
    kb = E.Profil(name="kb", art=E.ART_SCHLUESSELBUND)
    assert lokaler_tresor.ist_selber_speicher(fremdquellen.Quelle("schluesselbund", "GNOME-Schlüsselbund"), kb)
    assert E.gleicher_speicher(kb, E.Profil(name="kb2", art=E.ART_SCHLUESSELBUND))
    from tresorwart import bereinigen
    with pytest.raises(fremdquellen.QuelleFehler, match="Haupttresor selbst"):
        bereinigen.bereinigen(fremdquellen.Quelle("firefox", "x", str(ordner)), ["a"], E.UMGANG_LOESCHEN, "", [],
                              stark, haupt=p)


@pytest.mark.skipif(not (shutil.which("gnome-keyring-daemon") and shutil.which("dbus-run-session")),
                    reason="gnome-keyring fehlt")
def test_schluesselbund_als_haupttresor_isoliert(tmp_path):
    skript = tmp_path / "s.py"
    skript.write_text(f"""
import sys, json
sys.path.insert(0, {str(HIER.parent)!r}); sys.path.insert(0, {str(HIER)!r})
import gi; gi.require_version('Secret', '1')
from gi.repository import Secret
git = Secret.Schema.new('org.gnome.keyring.NetworkPassword', Secret.SchemaFlags.NONE,
    {{'server': Secret.SchemaAttributeType.STRING, 'user': Secret.SchemaAttributeType.STRING}})
Secret.password_store_sync(git, {{'server': 'git.example', 'user': 'ich'}}, Secret.COLLECTION_DEFAULT, 'git', 'git-pw', None)
from tresorwart import lokaler_tresor, modell
from tresorwart.schreiben import Uebernahme, ziel_fuer
from test_fremdquellen import stark
c = lokaler_tresor.LokalClient('schluesselbund'); c.entsperren('')
z = ziel_fuer(c)
erg = []
a = z.uebernehmen(Uebernahme('Neu', 'bob', 'Neu-Pw-77!', ['https://neu.example/x']))
liste = lambda: sorted((e.benutzer, e.pw_sha1 == modell.sha1_hex('Neu-Pw-77!'), e.pw_sha1 == modell.sha1_hex('Neu-2'))
                       for e in modell.aus_bw_liste(c.eintraege(), stark))
erg.append(liste())
z.passwort_ersetzen(a.neu_id, 'Neu-2'); erg.append(liste())
git_id = next(i['id'] for i in c.eintraege() if i['login']['username'] == 'ich')
try:
    z.passwort_ersetzen(git_id, 'x'); erg.append('git geändert!')
except Exception as e:
    erg.append('Programm' in str(e))
z.rueckgaengig(); erg.append(liste())
z.rueckgaengig(); erg.append(liste())
print(json.dumps(erg))
""")
    heim = tmp_path / "heim"
    heim.mkdir()
    umg = {"HOME": str(heim), "XDG_DATA_HOME": str(heim / "d"), "XDG_CONFIG_HOME": str(heim / "c"),
           "XDG_RUNTIME_DIR": str(tmp_path), "PATH": os.environ["PATH"], "LANGUAGE": "de"}
    r = subprocess.run(["dbus-run-session", "--", "sh", "-c",
                        f"printf 'test' | gnome-keyring-daemon --unlock --components=secrets >/dev/null; "
                        f"{sys.executable} {skript}"], env=umg, capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not r.stdout.strip():
        pytest.skip(f"isolierter Schlüsselbund startet nicht: {r.stderr[-1500:]}")
    erg = json.loads(r.stdout.strip().splitlines()[-1])
    assert erg == [[["bob", True, False], ["ich", False, False]],
                   [["bob", False, True], ["ich", False, False]],
                   True,
                   [["bob", True, False], ["ich", False, False]],
                   [["ich", False, False]]]


def test_chromium_gesperrt_fasst_nichts_an(tmp_path):
    prof = tmp_path / "p"
    _chrome_profil(prof)
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium")
    c.entsperren("")
    ziel = ziel_fuer(c)
    fremd = sqlite3.connect(prof / "Login Data")          # „Browser“ hält die Datenbank exklusiv
    fremd.execute("PRAGMA locking_mode=EXCLUSIVE")
    fremd.execute("BEGIN EXCLUSIVE")
    try:
        vorher = (prof / "Login Data").read_bytes()
        with pytest.raises(BwFehler, match="Benutzung"):
            ziel.uebernehmen(Uebernahme("x", "c", "pw", ["https://x.example"]))
        assert (prof / "Login Data").read_bytes() == vorher
    finally:
        fremd.rollback()
        fremd.close()
    with pytest.raises(BwFehler, match="Schlüsselbund|Webadressen") as ex:   # Fehler vor dem Commit: Datei bleibt
        ziel.uebernehmen(Uebernahme("x", "c", "pw", ["ftp://x.example"]))
    assert "Webadressen" in str(ex.value)


def test_origin():
    o = lokaler_tresor._origin
    assert o(["https://Bücher.example:443/a?b"]) == "https://xn--bcher-kva.example"
    assert o(["http://[::1]:8080/x"]) == "http://[::1]:8080"
    assert o(["https://x.example:99999", "https://y.example"]) == "https://y.example"
    assert o(["androidapp://x", "mailto:a@b"]) is None
    assert o(["https://evil.example\\@bank.example/"]) is None          # Browser: Host wäre evil.example
    assert o(["https://ba nk.example/", "https://bank.example"]) == "https://bank.example"
    assert o(["https://a_b.example/"]) == "https://a_b.example"


@nss_da
def test_firefox_keine_doppelten(tmp_path):
    prof = _firefox_profil(tmp_path, "", [
        {"uri": "https://alt.example", "benutzer": "anna", "passwort": "alt-pw-1", "geaendert_ms": None}])
    c = lokaler_tresor.LokalClient(E.ART_FIREFOX, str(prof))
    c.entsperren("")
    with pytest.raises(BwFehler, match="schon"):
        ziel_fuer(c).uebernehmen(Uebernahme("x", "anna", "neu", ["https://alt.example/login"]))


def test_origin_uts46():
    pytest.importorskip("idna")
    assert lokaler_tresor._origin(["https://straße.de/"]) == "https://xn--strae-oqa.de"


def test_chromium_ersetzen_prueft_ziel(tmp_path):
    prof = tmp_path / "p"
    _chrome_profil(prof)
    c = lokaler_tresor.LokalClient(E.ART_CHROMIUM, str(prof), "chromium")
    c.entsperren("")
    ziel = ziel_fuer(c)
    with pytest.raises(BwFehler, match="inzwischen geändert"):
        ziel.passwort_ersetzen("Login Data#1", "neu-1", erwartet_sha1=modell.sha1_hex("anders"))
    assert _liste(c) == {("anna", modell.sha1_hex("alt-pw-1"))}
    ziel.passwort_ersetzen("Login Data#1", "neu-1", erwartet_sha1=modell.sha1_hex("alt-pw-1"))
    assert _liste(c) == {("anna", modell.sha1_hex("neu-1"))}
