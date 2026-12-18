"""Klartext frisch aus der Quelle holen und in den Haupttresor schreiben."""

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from tresorwart import fremdquellen, schreiben
from tresorwart.bwclient import BwFehler
from tresorwart.modell import sha1_hex
from tests.test_fremdquellen import HIER, _chromium_profil, _chromium_wert, _firefox_profil, _webkit, nss_da, stark

T = datetime(2025, 3, 1, tzinfo=timezone.utc)


def test_chromium_klartext(tmp_path):
    prof = tmp_path / ".config/chromium/Default"
    _chromium_profil(prof, [
        ("https://a.example/login", "anna", _chromium_wert("Sommer2019!", b"v10", b"peanuts"), 0, _webkit(T), 0),
        ("https://b.example/", "bob", _chromium_wert("lang-und-sicher-42", b"v11", b"geheim"), 0, _webkit(T), 0),
    ])
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "chromium")
    es = fremdquellen.chromium_lesen(q, stark, v11_passwort=lambda app: b"geheim")
    b = next(e for e in es if e.benutzer == "bob")
    k = fremdquellen.chromium_klartext(q, b.ref, fremdquellen.Abbruch(), v11_passwort=lambda app: b"geheim")
    assert (k.benutzer, k.passwort, k.uris) == ("bob", "lang-und-sicher-42", ["https://b.example/"])
    a = next(e for e in es if e.benutzer == "anna")
    assert q.klartext(a.ref, pw_sha1=a.pw_sha1).passwort == "Sommer2019!"
    with pytest.raises(fremdquellen.QuelleFehler, match="geändert"):
        q.klartext(a.ref, pw_sha1=sha1_hex("anders"))
    with pytest.raises(fremdquellen.QuelleFehler, match="nicht mehr da"):
        q.klartext("Login Data#999")
    with pytest.raises(fremdquellen.QuelleFehler, match="Ungültig"):
        q.klartext("../../etc/passwd#1")


@nss_da
def test_firefox_klartext(tmp_path):
    _firefox_profil(tmp_path, "Haupt-Test-1", [
        {"uri": "https://x.example", "benutzer": "u", "passwort": "pw-x-123456789", "geaendert_ms": None},
        {"uri": "https://y.example", "benutzer": "v", "passwort": "pw-y", "geaendert_ms": None}])
    q = next(q for q in fremdquellen.finden(tmp_path) if q.art == "firefox")
    es = q.lesen(stark, "Haupt-Test-1")
    y = next(e for e in es if e.benutzer == "v")
    with pytest.raises(fremdquellen.HauptpasswortNoetig):
        q.klartext(y.ref)
    k = q.klartext(y.ref, "Haupt-Test-1", pw_sha1=y.pw_sha1)
    assert (k.benutzer, k.passwort, k.uris) == ("v", "pw-y", ["https://y.example"])
    with pytest.raises(fremdquellen.QuelleFehler, match="nicht mehr da"):
        q.klartext("{gibt-es-nicht}", "Haupt-Test-1")


@pytest.mark.skipif(not (shutil.which("gnome-keyring-daemon") and shutil.which("dbus-run-session")),
                    reason="gnome-keyring fehlt")
def test_schluesselbund_klartext_isoliert(tmp_path):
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
e = fremdquellen.schluesselbund_lesen(lambda pw, h: 1)[0]
k = fremdquellen.Quelle('schluesselbund', 'GNOME-Schlüsselbund').klartext(e.ref, pw_sha1=e.pw_sha1)
print(json.dumps([k.benutzer, k.passwort == 'Sommer2019!', k.uris, k.name]))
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
    assert json.loads(r.stdout.strip().splitlines()[-1]) == ["anna", True, ["https://forum.example"], "Forum"]


# ------------------------------------------------------------------ KeePass als Haupttresor
@pytest.fixture
def kdbx(tmp_path):
    pykeepass = pytest.importorskip("pykeepass")
    datei = tmp_path / "haupt.kdbx"
    kp = pykeepass.create_database(str(datei), password="kp-haupt-1")
    a = kp.add_entry(kp.root_group, "Kino", "max", "kino-1", url="https://kino.example")
    b = kp.add_entry(kp.root_group, "Kino alt", "max", "kino-alt", url="https://www.kino.example",
                     otp="otpauth://totp/k?secret=JBSWY3DPEHPK3PXP", notes="alte Notiz")
    kp.save()
    os.chmod(datei, 0o600)
    from tresorwart.keepass import KeePassClient
    c = KeePassClient(str(datei))
    c.entsperren("kp-haupt-1")
    return c, str(a.uuid), str(b.uuid)


def _neu_oeffnen(c):
    from pykeepass import PyKeePass
    return PyKeePass(c.datei, password="kp-haupt-1")


def test_keepass_ziel_uebernehmen_ersetzen_rueckgaengig(kdbx):
    c, a_id, _ = kdbx
    z = schreiben.ziel_fuer(c)
    assert isinstance(z, schreiben.KeePassZiel)
    u = schreiben.Uebernahme("Shop", "anna", "shop-1", ["https://shop.example", "https://login.shop.example"])
    akt = z.uebernehmen(u)
    assert u.passwort == ""                                         # Klartext sofort weg
    kp = _neu_oeffnen(c)
    e = kp.find_entries(title="Shop", first=True)
    assert (e.username, e.password, e.url) == ("anna", "shop-1", "https://shop.example")
    assert e.get_custom_property("KP2A_URL") == "https://login.shop.example" and str(e.uuid) == akt.neu_id
    assert oct(os.stat(c.datei).st_mode & 0o777) == "0o600"
    z.passwort_ersetzen(a_id, "kino-2", ["https://neu.kino.example"])
    e = _neu_oeffnen(c).find_entries(title="Kino", first=True)
    assert e.password == "kino-2" and [h.password for h in e.history] == ["kino-1"]
    with pytest.raises(BwFehler, match="schon gleich"):
        z.passwort_ersetzen(a_id, "kino-2")
    assert z.rueckgaengig().startswith("Rückgängig: Passwort")
    assert _neu_oeffnen(c).find_entries(title="Kino", first=True).password == "kino-1"
    assert z.rueckgaengig().startswith("Rückgängig: „Shop“")
    assert _neu_oeffnen(c).find_entries(title="Shop", first=True) is None
    assert len(c.eintraege()) == 2                                  # Client hat den alten Stand wieder
    assert not os.path.exists(c.datei + ".tresorwart-tmp")


def test_keepass_ziel_zusammenfuehren(kdbx):
    c, a_id, b_id = kdbx
    z = schreiben.ziel_fuer(c)
    z.zusammenfuehren(a_id, [b_id])
    kp = _neu_oeffnen(c)
    a = kp.find_entries(title="Kino", first=True)
    assert a.otp and "alte Notiz" in a.notes and a.get_custom_property("KP2A_URL") == "https://www.kino.example"
    assert a.get_custom_property(schreiben.FELD_DUBLETTE) == "kino-alt"
    b = kp.find_entries(title="Kino alt", first=True)
    assert b.group == kp.recyclebin_group                           # Papierkorb, nicht weg
    assert [i["name"] for i in c.eintraege()] == ["Kino"]


def test_keepass_ziel_fremde_aenderung(kdbx):
    c, a_id, _ = kdbx
    z = schreiben.ziel_fuer(c)
    z.passwort_ersetzen(a_id, "kino-2")
    kp = _neu_oeffnen(c)                                            # „KeePassXC“ ändert die Datei
    kp.add_entry(kp.root_group, "Fremd", "x", "y")
    kp.save(transformed_key=kp.transformed_key)
    with pytest.raises(BwFehler, match="inzwischen geändert"):
        z.rueckgaengig()
    z.uebernehmen(schreiben.Uebernahme("Neu", "n", "n-1"))         # liest erst neu, verliert nichts
    titel = {e.title for e in _neu_oeffnen(c).entries}
    assert {"Fremd", "Neu", "Kino"} <= titel


def test_konto_klartext_keepass(tmp_path, monkeypatch, kdbx):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    from tresorwart import einstellungen as E
    c, a_id, _ = kdbx
    E.Profil(name="konto-kp", art=E.ART_KEEPASS, datei=c.datei).speichern()
    q = fremdquellen.konten_quellen()[0]
    with pytest.raises(fremdquellen.HauptpasswortNoetig):
        q.klartext(a_id)
    k = q.klartext(a_id, "kp-haupt-1", pw_sha1=sha1_hex("kino-1"))
    assert (k.benutzer, k.passwort, k.name) == ("max", "kino-1", "Kino")


def test_keepass_ziel_neuer_schluessel(kdbx):
    c, a_id, _ = kdbx
    kp = _neu_oeffnen(c)
    kp.save()                                                       # neues KDF-Salz (z. B. Passwort geändert)
    with pytest.raises(BwFehler, match="neu entsperren"):
        schreiben.ziel_fuer(c).passwort_ersetzen(a_id, "kino-2")
    assert _neu_oeffnen(c).find_entries(title="Kino", first=True).password == "kino-1"


def test_rueckgaengig_nur_von_hinten(kdbx):
    c, a_id, _ = kdbx
    z = schreiben.ziel_fuer(c)
    a1 = z.uebernehmen(schreiben.Uebernahme("A", "a", "a-1"))
    a2 = z.uebernehmen(schreiben.Uebernahme("B", "b", "b-1"))
    with pytest.raises(BwFehler, match="Erst die späteren"):
        z.rueckgaengig([a1])
    assert z.seit(a1.nr - 1) == [a1, a2]
    assert z.rueckgaengig([a1, a2]) == "Rückgängig: 2 Änderungen"
    assert {e.title for e in _neu_oeffnen(c).entries} == {"Kino", "Kino alt"}
    z.uebernehmen(schreiben.Uebernahme("C", "c", "c-1"))
    z.leeren()
    with pytest.raises(BwFehler, match="Nichts"):
        z.rueckgaengig()
    assert "c-1" not in repr(z) and "passwort" not in repr(schreiben.Uebernahme("x", "y", "geheim-123"))


def test_keepass_zusammenfuehren_verweigert(kdbx):
    c, a_id, b_id = kdbx
    kp = _neu_oeffnen(c)
    kp.find_entries(title="Kino alt", first=True).set_custom_property("KPEX_PASSKEY_CREDENTIAL_ID", "x")
    kp.save(transformed_key=kp.transformed_key)
    with pytest.raises(BwFehler, match="Passkey"):
        schreiben.ziel_fuer(c).zusammenfuehren(a_id, [b_id])
    assert len(_neu_oeffnen(c).entries) == 2


# ------------------------------------------------------------------ Bitwarden mit nachgebautem bw serve
class FakeBw:
    def __init__(self):
        self.items, self.papierkorb, self.n, self.sync_fehler, self.delete_fehler = {}, {}, 0, False, False
        self.aufrufe = []

    def _rev(self):
        self.n += 1
        return f"2026-12-17T00:00:{self.n:02d}.000Z"

    def _anfrage(self, m, pfad, koerper=None, zeit=120):
        import copy as _c
        self.aufrufe.append((m, pfad))
        if pfad == "/sync":
            if self.sync_fehler:
                raise BwFehler("sync kaputt")
            return {}
        if m == "POST" and pfad == "/object/item":
            i = f"id{len(self.items) + len(self.papierkorb) + 1}"
            self.items[i] = {**_c.deepcopy(koerper), "id": i, "revisionDate": self._rev()}
            return _c.deepcopy(self.items[i])
        if pfad == "/list/object/folders":
            return {"data": [{"id": "f-a", "name": "Bank"}, {"id": "f-b", "name": "Alt"}]}
        i = pfad.rsplit("/", 1)[1]
        if m == "GET":
            return _c.deepcopy(self.items[i])
        if m == "PUT":
            if koerper.get("revisionDate") and koerper["revisionDate"] != self.items[i]["revisionDate"]:
                raise BwFehler("The client copy of this cipher is out of date. Resync the client and try again.")
            alt = self.items[i]
            h = list(alt.get("passwordHistory") or [])
            if (alt.get("login") or {}).get("password") != (koerper.get("login") or {}).get("password"):
                h.insert(0, {"password": alt["login"]["password"]})
            self.items[i] = {**_c.deepcopy(koerper), "passwordHistory": h, "revisionDate": self._rev()}
            return _c.deepcopy(self.items[i])
        if m == "DELETE":
            if self.delete_fehler:
                raise BwFehler("Netz weg")
            self.papierkorb[i] = self.items.pop(i)
            return {}
        if m == "POST" and pfad.startswith("/restore/"):
            self.items[i] = self.papierkorb.pop(i)
            return {}
        raise AssertionError(pfad)


def test_bitwarden_sync_fehler_trotzdem_im_journal():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    bw.sync_fehler = True
    a = z.uebernehmen(schreiben.Uebernahme("Shop", "anna", "shop-1", ["https://shop.example"]))
    assert z.letzte is a and a.neu_id in bw.items
    bw.sync_fehler = False
    assert z.rueckgaengig().startswith("Rückgängig")                  # holt Sync nach, dann Papierkorb
    assert a.neu_id in bw.papierkorb


def test_bitwarden_ersetzen_und_fremde_aenderung():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Kino", "max", "kino-1"))
    z.passwort_ersetzen(a.neu_id, "kino-2")
    it = bw.items[a.neu_id]
    assert it["login"]["password"] == "kino-2" and [h["password"] for h in it["passwordHistory"]] == ["kino-1"]
    # jemand anderes ändert den Eintrag → Rückgängig verweigert, nichts überschrieben
    bw.items[a.neu_id] = {**bw.items[a.neu_id], "name": "Kino (Familie)", "revisionDate": bw._rev()}
    with pytest.raises(BwFehler, match="anderswo geändert"):
        z.rueckgaengig()
    assert bw.items[a.neu_id]["name"] == "Kino (Familie)"


def test_bitwarden_zusammenfuehren_teilweise_und_verlauf():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("GitLab", "max", "g-1"))
    bw.items[a.neu_id]["passwordHistory"] = [{"password": "uralt"}]
    b = z.uebernehmen(schreiben.Uebernahme("GitLab 2", "max", "g-2", totp="otpauth://x"))
    c = z.uebernehmen(schreiben.Uebernahme("GitLab 3", "max", "g-1"))
    bw.delete_fehler = True
    with pytest.raises(BwFehler, match="Netz"):
        z.zusammenfuehren(a.neu_id, [b.neu_id, c.neu_id])
    m = z.letzte
    assert m.art == "zusammengefuehrt" and m.geloescht == []         # PUT ist passiert → im Journal
    felder = bw.items[a.neu_id]["fields"]
    assert [f["value"] for f in felder] == ["g-2"]                      # nicht „uralt“, nicht doppelt g-1
    assert bw.items[a.neu_id]["login"]["totp"] == "otpauth://x"
    bw.delete_fehler = False
    z.rueckgaengig()
    assert bw.items[a.neu_id]["login"]["totp"] is None and not bw.items[a.neu_id]["fields"]


def test_bitwarden_zwei_schritte_auf_einem_eintrag_rueckgaengig():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Kino", "max", "kino-1"))
    b = z.passwort_ersetzen(a.neu_id, "kino-2")
    z.rueckgaengig([b])                                                # einzeln, wie zwei Hinweise
    assert z.rueckgaengig([a]).startswith("Rückgängig")
    assert a.neu_id in bw.papierkorb
    c = z.uebernehmen(schreiben.Uebernahme("Shop", "s", "s-1"))
    d = z.passwort_ersetzen(c.neu_id, "s-2")
    assert z.rueckgaengig([c, d]) == "Rückgängig: 2 Änderungen"        # beide auf einmal


def test_keepass_nie_leer_schreiben(kdbx):
    c, a_id, _ = kdbx
    with pytest.raises(BwFehler, match="leere"):
        schreiben._atomar_schreiben(c.datei, b"")
    z = schreiben.ziel_fuer(c)
    a = z.passwort_ersetzen(a_id, "kino-2")
    a.datei_vorher = b""                                               # wie leeren() im Hauptfaden
    with pytest.raises(BwFehler, match="gesperrt"):
        z.rueckgaengig([a])
    assert _neu_oeffnen(c).find_entries(title="Kino", first=True).password == "kino-2"


def test_bitwarden_geteilt_erwartet_und_uri_regeln():
    from tresorwart.modell import sha1_hex
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Bank", "max", "bank-1", ["https://bank.example"]))
    b = z.uebernehmen(schreiben.Uebernahme("Bank 2", "max", "bank-2", ["https://login.bank.example"]))
    # Passwort im Ziel inzwischen von Hand geändert: nichts überschreiben
    with pytest.raises(BwFehler, match="inzwischen geändert"):
        z.passwort_ersetzen(a.neu_id, "neu-3", erwartet_sha1=sha1_hex("anders"))
    assert bw.items[a.neu_id]["login"]["password"] == "bank-1"
    z.passwort_ersetzen(a.neu_id, "neu-3", erwartet_sha1=sha1_hex("bank-1"))
    assert bw.items[a.neu_id]["login"]["password"] == "neu-3"
    # Abgleich-Regel (match) des behaltenen Eintrags bleibt beim Zusammenführen erhalten
    bw.items[a.neu_id]["login"]["uris"][0]["match"] = 3          # „Exakt“
    z.zusammenfuehren(a.neu_id, [b.neu_id])
    uris = bw.items[a.neu_id]["login"]["uris"]
    assert uris[0] == {"match": 3, "uri": "https://bank.example"} and uris[1]["uri"] == "https://login.bank.example"
    # Einträge einer Organisation: weder ersetzen noch zusammenführen
    c = z.uebernehmen(schreiben.Uebernahme("Familie", "max", "fam-1", ["https://fam.example"]))
    bw.items[c.neu_id]["organizationId"] = "org-1"
    with pytest.raises(BwFehler, match="Organisation"):
        z.passwort_ersetzen(c.neu_id, "x")
    with pytest.raises(BwFehler, match="Organisation"):
        z.zusammenfuehren(a.neu_id, [c.neu_id])
    assert c.neu_id in bw.items and bw.items[c.neu_id]["login"]["password"] == "fam-1"


def test_dubletten_ohne_geteilte():
    from tresorwart import abgleich, modell
    def item(i, org=None):
        return {"id": i, "type": 1, "name": "x", "organizationId": org,
                "login": {"username": "max", "password": f"p-{i}", "uris": [{"uri": "https://x.example"}]}}
    es = modell.aus_bw_liste([item("a"), item("b", "org-1")], lambda pw, h: 3)
    assert abgleich.dubletten(es) == []
    es = modell.aus_bw_liste([item("a"), item("b")], lambda pw, h: 3)
    assert len(abgleich.dubletten(es)) == 1


def test_keepass_erwartet(kdbx):
    from tresorwart.modell import sha1_hex
    c, a_id, _ = kdbx
    z = schreiben.ziel_fuer(c)
    with pytest.raises(BwFehler, match="inzwischen geändert"):
        z.passwort_ersetzen(a_id, "kino-9", erwartet_sha1=sha1_hex("nicht-kino"))
    assert _neu_oeffnen(c).find_entries(title="Kino", first=True).password == "kino-1"
    z.passwort_ersetzen(a_id, "kino-9", erwartet_sha1=sha1_hex("kino-1"))
    assert _neu_oeffnen(c).find_entries(title="Kino", first=True).password == "kino-9"


def test_atomar_schreiben_folgt_verknuepfung_und_verweigert_harte_links(tmp_path):
    echt = tmp_path / "sync" / "pw.kdbx"
    echt.parent.mkdir()
    echt.write_bytes(b"alt")
    os.chmod(echt, 0o640)
    link = tmp_path / "pw.kdbx"
    os.symlink(echt, link)
    schreiben._atomar_schreiben(str(link), b"neu")
    assert link.is_symlink() and echt.read_bytes() == b"neu"           # Verknüpfung bleibt, echte Datei neu
    assert oct(os.stat(echt).st_mode & 0o777) == "0o640"
    os.link(echt, tmp_path / "zweiter-name")
    with pytest.raises(BwFehler, match="harte Links"):
        schreiben._atomar_schreiben(str(echt), b"x")
    assert echt.read_bytes() == b"neu"


def test_bitwarden_zusammenfuehren_ordner_favorit_und_passkey():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Shop", "max", "s-1"))
    b = z.uebernehmen(schreiben.Uebernahme("Shop alt", "max", "s-1"))
    c = z.uebernehmen(schreiben.Uebernahme("Shop uralt", "max", "s-1"))
    bw.items[b.neu_id].update(folderId="ordner-b", favorite=True)
    bw.items[c.neu_id]["folderId"] = "ordner-c"
    z.zusammenfuehren(a.neu_id, [b.neu_id, c.neu_id])
    it = bw.items[a.neu_id]
    assert it["folderId"] == "ordner-b" and it["favorite"] is True
    z.rueckgaengig()
    assert not bw.items[a.neu_id].get("folderId") and not bw.items[a.neu_id].get("favorite")
    d = z.uebernehmen(schreiben.Uebernahme("Shop 4", "max", "s-1"))
    bw.items[d.neu_id]["attachments"] = [{"id": "x"}]
    with pytest.raises(schreiben.VonHandNoetig):
        z.zusammenfuehren(a.neu_id, [d.neu_id])


def test_bitwarden_konflikte_und_wahl():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Bank", "max", "b-neu"))
    b = z.uebernehmen(schreiben.Uebernahme("Bank (alt)", "max", "b-alt"))
    bw.items[a.neu_id].update(notes="PIN-Brief liegt im Ordner", folderId="f-a")
    bw.items[b.neu_id].update(notes="Kundennummer 1", folderId="f-b", reprompt=1,
                              fields=[{"name": "Kundennr", "value": "1", "type": 0}])
    bw.items[a.neu_id]["fields"] = [{"name": "Kundennr", "value": "2", "type": 0}]
    bw.items[a.neu_id]["login"]["totp"] = "SEED-A"
    bw.items[b.neu_id]["login"]["totp"] = "SEED-B"
    k = {x.schluessel: x for x in z.zusammenfuehren_pruefen(a.neu_id, [b.neu_id]).konflikte}
    assert set(k) == {"name", "passwort", "totp", "notizen", "ordner", "feld:Kundennr"}
    assert "b-neu" not in repr(k) and "SEED" not in repr(k)          # nie Klartext von Passwort/Einmalcode
    assert bw.items[a.neu_id]["login"]["password"] == "b-neu"        # Prüfen ändert nichts
    with pytest.raises(schreiben.VonHandNoetig):                    # Sammeln: bei Abweichung nicht anfassen
        z.zusammenfuehren(a.neu_id, [b.neu_id], nur_ohne_konflikt=True)
    z.zusammenfuehren(a.neu_id, [b.neu_id], {"name": a.neu_id, "passwort": b.neu_id, "totp": b.neu_id,
                                              "notizen": "alle", "ordner": b.neu_id, "feld:Kundennr": b.neu_id})
    it = bw.items[a.neu_id]
    felder = {(f["name"], f["value"]) for f in it["fields"]}
    assert it["name"] == "Bank" and it["login"]["password"] == "b-alt" and it["login"]["totp"] == "SEED-B"
    assert (schreiben.FELD_DUBLETTE, "b-neu") in felder                 # nicht gewähltes Passwort bleibt
    assert (schreiben.FELD_TOTP_DUBLETTE, "SEED-A") in felder           # nicht gewählter Einmalcode bleibt
    assert ("Kundennr", "1") in felder and ("Kundennr", "2") not in felder
    assert "PIN-Brief" in it["notes"] and "Kundennummer 1" in it["notes"]
    assert it["folderId"] == "f-b" and it["reprompt"] == 1


def test_keepass_konflikte_und_wahl(kdbx):
    c, a_id, b_id = kdbx
    z = schreiben.ziel_fuer(c)
    k = {x.schluessel for x in z.zusammenfuehren_pruefen(a_id, [b_id]).konflikte}
    assert {"name", "passwort"} <= k and "totp" not in k              # nur einer hat TOTP → kein Konflikt
    with pytest.raises(schreiben.VonHandNoetig):
        z.zusammenfuehren(a_id, [b_id], nur_ohne_konflikt=True)
    z.zusammenfuehren(a_id, [b_id], {"name": b_id, "passwort": b_id, "notizen": b_id})
    kp = _neu_oeffnen(c)
    e = [x for x in kp.entries if x.group != kp.recyclebin_group]
    assert len(e) == 1 and e[0].title == "Kino alt" and e[0].password == "kino-alt"
    assert e[0].get_custom_property(schreiben.FELD_DUBLETTE) == "kino-1" and e[0].notes == "alte Notiz"
    assert e[0].otp


def test_konflikte_leer_ist_kein_konflikt():
    M = schreiben.Merkmale
    k = schreiben.konflikte([M("1", "X", "p", "", "", [], "", ""), M("2", "X", "p", "", "notiz", [("a", "1", 0)], "o", "O")])
    assert k == []


def test_bitwarden_gleichnamige_felder_und_leeres_passwort():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Konto", "max", "k-1"))
    b = z.uebernehmen(schreiben.Uebernahme("Konto", "max", "k-1"))
    bw.items[a.neu_id]["fields"] = [{"name": "Frage", "value": "Q1", "type": 0},
                                    {"name": "Frage", "value": "Q2", "type": 0},
                                    {"name": "PIN", "value": "1111", "type": 0}]
    bw.items[b.neu_id]["fields"] = [{"name": "Frage", "value": "Q3", "type": 0},
                                    {"name": "PIN", "value": "2222", "type": 1}]
    k = {x.schluessel: x for x in z.zusammenfuehren_pruefen(a.neu_id, [b.neu_id]).konflikte}
    assert "1111" not in repr(k["feld:PIN"].optionen) and "2222" not in repr(k["feld:PIN"].optionen)
    z.zusammenfuehren(a.neu_id, [b.neu_id], {"feld:Frage": a.neu_id, "feld:PIN": a.neu_id})
    felder = {(f["name"], f["value"]) for f in bw.items[a.neu_id]["fields"]}
    assert {("Frage", "Q1"), ("Frage", "Q2"), ("PIN", "1111"), ("PIN (Dublette)", "2222")} <= felder
    assert ("Frage", "Q3") not in felder
    c = z.uebernehmen(schreiben.Uebernahme("Leer", "max", "l-1"))
    d = z.uebernehmen(schreiben.Uebernahme("Leer", "max", "l-2"))
    bw.items[c.neu_id]["login"]["password"] = None
    z.zusammenfuehren(c.neu_id, [d.neu_id])
    assert bw.items[c.neu_id]["login"]["password"] == "l-2"
    assert "l-2" not in repr(schreiben.Merkmale("1", "x", "l-2", "t", "n", [("a", "l-2", 1)]))


def test_keepass_alte_dubletten_und_felder_bleiben(kdbx):
    c, a_id, b_id = kdbx
    kp = _neu_oeffnen(c)
    import uuid
    a = kp.find_entries(uuid=uuid.UUID(a_id), first=True)
    b = kp.find_entries(uuid=uuid.UUID(b_id), first=True)
    b.set_custom_property(schreiben.FELD_DUBLETTE, "uralt", protect=True)
    b.set_custom_property("PIN", "2222", protect=True)
    b.set_custom_property("Kunde", "K7")
    a.set_custom_property("PIN", "1111", protect=True)
    a.set_custom_property("Kunde", "")
    kp.save(transformed_key=kp.transformed_key)
    c.synchronisieren()
    z = schreiben.ziel_fuer(c)
    z.zusammenfuehren(a_id, [b_id], {"feld:PIN": a_id})
    e = _neu_oeffnen(c).find_entries(uuid=uuid.UUID(a_id), first=True)
    werte = set((e.custom_properties or {}).values())
    assert {"uralt", "kino-alt", "2222", "1111"} <= werte
    assert e.get_custom_property("PIN") == "1111" and e.get_custom_property("Kunde") == "K7"


def test_keepass_zusammenfuehren_ohne_einmalcode(tmp_path):
    pykeepass = pytest.importorskip("pykeepass")
    datei = tmp_path / "ohne.kdbx"
    kp = pykeepass.create_database(str(datei), password="kp-haupt-1")
    a = kp.add_entry(kp.root_group, "Shop", "max", "s-1", url="https://shop.example")
    b = kp.add_entry(kp.root_group, "Shop 2", "max", "s-1", url="https://shop.example")
    kp.save()
    os.chmod(datei, 0o600)
    from tresorwart.keepass import KeePassClient
    c = KeePassClient(str(datei))
    c.entsperren("kp-haupt-1")
    schreiben.ziel_fuer(c).zusammenfuehren(str(a.uuid), [str(b.uuid)], {"name": str(a.uuid)})
    assert [e["name"] for e in c.eintraege()] == ["Shop"]


def test_vergleich_benutzer_und_genaue_passwoerter():
    M = schreiben.Merkmale
    v = schreiben.vergleich([M("1", "X", "abc", "", "", [], benutzer="Max@x.de"),
                             M("2", "X", "abc ", "", "", [], benutzer="max@x.de")])
    keys = {k.schluessel for k in v.konflikte}
    assert keys == {"benutzer", "passwort"}
    zeilen = {z.schluessel: z for z in v.zeilen}
    assert zeilen["benutzer"].wahl and zeilen["passwort"].wahl
    assert "abc" not in repr(v.zeilen) and "abc" not in repr(v.konflikte)


def test_vergleich_adressen_zeigt_nur_neue():
    M = schreiben.Merkmale
    lang = "https://access.example/realms/x/protocol/openid-connect/auth?response_type=code&state=abc"
    v = schreiben.vergleich([M("1", "X", "p", "", "", [], adressen=["https://a.example"]),
                             M("2", "X", "p", "", "", [], adressen=["https://a.example", lang]),
                             M("3", "X", "p", "", "", [], adressen=["https://a.example"])])
    z = {r.schluessel: r for r in v.zeilen}["adressen"]
    assert z.werte[0] == "https://a.example"
    assert z.werte[1].startswith("+ https://access.example/") and z.werte[1].endswith("?…") and "state" not in z.werte[1]
    assert z.werte[2] == "(gleich)"


def test_zusammenfuehren_mit_bearbeitung():
    bw = FakeBw()
    z = schreiben.Schreiber(bw)
    a = z.uebernehmen(schreiben.Uebernahme("Shop", "max", "s-1", ["https://shop.example"]))
    b = z.uebernehmen(schreiben.Uebernahme("Shop alt", "max", "s-1", ["https://shop.example/login?state=x"]))
    bw.items[b.neu_id]["notes"] = "alt"
    v = z.zusammenfuehren_pruefen(a.neu_id, [b.neu_id])
    assert v.adressen_alle == ["https://shop.example", "https://shop.example/login?state=x"]
    assert v.notizen_alle == "alt"
    z.zusammenfuehren(a.neu_id, [b.neu_id], {"name_text": " Mein Shop ", "benutzer_text": "max@shop",
                                              "notizen_text": "neu", "adressen_weg": ("https://shop.example/login?state=x",)})
    it = bw.items[a.neu_id]
    assert it["name"] == "Mein Shop" and it["login"]["username"] == "max@shop" and it["notes"] == "neu"
    assert [u["uri"] for u in it["login"]["uris"]] == ["https://shop.example"]


def test_keepass_zusammenfuehren_mit_bearbeitung(kdbx):
    c, a_id, b_id = kdbx
    z = schreiben.ziel_fuer(c)
    v = z.zusammenfuehren_pruefen(a_id, [b_id])
    assert "https://www.kino.example" in v.adressen_alle
    z.zusammenfuehren(a_id, [b_id], {"name_text": "Kino neu", "benutzer_text": "moritz", "notizen_text": "",
                                     "adressen_weg": ("https://kino.example",)})
    import uuid
    e = _neu_oeffnen(c).find_entries(uuid=uuid.UUID(a_id), first=True)
    assert e.title == "Kino neu" and e.username == "moritz" and not e.notes
    assert e.url == "https://www.kino.example" and not e.get_custom_property("KP2A_URL")
