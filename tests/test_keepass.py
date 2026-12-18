from datetime import datetime, timedelta, timezone

import pytest

pykeepass = pytest.importorskip("pykeepass")

from tresorwart import keepass, modell  # noqa: E402
from tresorwart.bwclient import BwFehler  # noqa: E402

PW = "Test-Hauptpasswort-1"


@pytest.fixture
def kdbx(tmp_path):
    pfad = tmp_path / "test.kdbx"
    kp = pykeepass.create_database(str(pfad), password=PW)
    g = kp.root_group
    kp.add_entry(g, "Bank", "max", "password", url="https://www.sparkasse.de")
    kp.add_entry(g, "Forum", "max", "Sommer2019!", url="forum.example.org")          # ohne Schema
    kp.add_entry(g, "Mail", "max@example.org", "Sommer2019!", url="https://posteo.de",
                 otp="otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
    e = kp.add_entry(g, "Bahn", "max", "zL4!mQ8#vR2@kT6&nW", url="https://www.bahn.de")
    e.set_custom_property("KPEX_PASSKEY_CREDENTIAL_ID", "abc")
    e.set_custom_property("KP2A_URL_1", "https://int.bahn.de")
    kp.add_entry(g, "Notiz ohne Passwort", "", "")
    weg = kp.add_entry(g, "Gelöscht", "x", "123456", url="https://old.example")
    kp.save()
    kp.trash_entry(weg)
    kp.save()
    return pfad


def test_lesen_wie_bw(kdbx):
    c = keepass.KeePassClient(str(kdbx))
    assert c.status()["status"] == "locked"
    c.entsperren(PW)
    assert c.entsperrt and c.status()["status"] == "unlocked"
    items = {i["name"]: i for i in c.eintraege()}
    assert "Gelöscht" not in items                                    # Papierkorb zählt nicht
    assert items["Forum"]["login"]["uris"] == [{"uri": "https://forum.example.org"}]
    assert items["Mail"]["login"]["totp"]
    assert items["Bahn"]["login"]["fido2Credentials"]
    assert {"uri": "https://int.bahn.de"} in items["Bahn"]["login"]["uris"]
    es = {e.name: e for e in modell.aus_bw_liste(list(items.values()), lambda pw, h: 4)}
    assert es["Forum"].pw_sha1 == es["Mail"].pw_sha1                    # Wiederverwendung erkennbar
    assert es["Mail"].hat_totp and es["Bahn"].hat_passkey
    assert not es["Notiz ohne Passwort"].hat_passwort
    assert es["Bank"].pw_geaendert is not None
    c.synchronisieren()
    c.sperren()
    assert not c.entsperrt
    with pytest.raises(BwFehler):
        c.eintraege()


def test_falsches_passwort_und_fehlende_datei(kdbx, tmp_path):
    c = keepass.KeePassClient(str(kdbx))
    with pytest.raises(BwFehler, match="falsch"):
        c.entsperren("falsch")
    assert not c.entsperrt
    # vorübergehend fehlende Datei: Konto bleibt eingerichtet, Entsperren meldet es
    weg = keepass.KeePassClient(str(tmp_path / "fehlt.kdbx"))
    assert weg.status()["status"] == "locked"
    with pytest.raises(BwFehler, match="nicht gefunden"):
        weg.entsperren(PW)
    assert keepass.KeePassClient("").status()["status"] == "unauthenticated"


def test_schluesseldatei(tmp_path):
    schl = tmp_path / "schluessel.key"
    schl.write_bytes(b"0123456789abcdef" * 4)
    pfad = tmp_path / "s.kdbx"
    kp = pykeepass.create_database(str(pfad), password=PW, keyfile=str(schl))
    kp.add_entry(kp.root_group, "A", "u", "pw")
    kp.save()
    with pytest.raises(BwFehler):
        keepass.KeePassClient(str(pfad)).entsperren(PW)              # ohne Schlüsseldatei
    c = keepass.KeePassClient(str(pfad), str(schl))
    c.entsperren(PW)
    assert [i["name"] for i in c.eintraege()] == ["A"]


class _V:
    def __init__(self, mtime, password, history=(), ctime=None):
        self.mtime, self.password, self.history, self.ctime = mtime, password, list(history), ctime


def test_passwortalter_aus_verlauf():
    t = datetime(2024, 1, 1, tzinfo=timezone.utc)
    tag = timedelta(days=1)
    # alt → neu am Tag 10, danach nur Benutzername geändert (Tag 20)
    e = _V(t + 20 * tag, "neu", [_V(t, "alt"), _V(t + 10 * tag, "neu")], ctime=t)
    assert keepass._pw_geaendert(e) == t + 10 * tag
    # Verlauf (evtl. gekürzt) immer gleich → älteste bekannte Version, nicht ctime
    assert keepass._pw_geaendert(_V(t + 5 * tag, "x", [_V(t + tag, "x")], ctime=t)) == t + tag
    # nie geändert, kein Verlauf → Anlagedatum
    assert keepass._pw_geaendert(_V(t + 5 * tag, "x", [], ctime=t)) == t


def test_passwort_nicht_behalten_und_datei_unveraendert(kdbx):
    vorher = (kdbx.read_bytes(), kdbx.stat().st_mtime_ns)
    c = keepass.KeePassClient(str(kdbx))
    c.entsperren(PW)
    assert c._kp.password is None and c._kp.keyfile is None
    c.eintraege()
    c.synchronisieren()                                    # unverändert: nichts neu lesen
    assert (kdbx.read_bytes(), kdbx.stat().st_mtime_ns) == vorher


def test_neu_einlesen_nach_aenderung(kdbx):
    c = keepass.KeePassClient(str(kdbx))
    c.entsperren(PW)
    andere = pykeepass.PyKeePass(str(kdbx), password=PW)   # „KeePassXC“ ändert die Datei
    andere.add_entry(andere.root_group, "Neu", "u", "pw")
    andere.save(transformed_key=andere.transformed_key)  # gleicher Schlüssel, gleiches Salz
    c.synchronisieren()
    assert "Neu" in {i["name"] for i in c.eintraege()}
    andere.password = "anderes-Passwort"                   # Hauptpasswort geändert
    andere.save()
    with pytest.raises(BwFehler, match="neu entsperren"):
        c.synchronisieren()
    assert not c.entsperrt


def test_nur_schluesseldatei(tmp_path):
    schl = tmp_path / "k.key"
    schl.write_bytes(b"x" * 64)
    pfad = tmp_path / "k.kdbx"
    kp = pykeepass.create_database(str(pfad), keyfile=str(schl))
    kp.add_entry(kp.root_group, "A", "u", "pw")
    kp.save()
    c = keepass.KeePassClient(str(pfad), str(schl))
    c.entsperren("")
    assert [i["name"] for i in c.eintraege()] == ["A"]


def test_verweis_otp_vorlagen_ohne_papierkorb(tmp_path):
    pfad = tmp_path / "v.kdbx"
    kp = pykeepass.create_database(str(pfad), password=PW)
    g = kp.root_group
    ziel = kp.add_entry(g, "Ziel", "u", "Geheim-Ziel-42")
    ref = kp.add_entry(g, "Verweis", "u", "x")
    ref.password = "{REF:P@I:" + ziel.uuid.hex.upper() + "}"
    o = kp.add_entry(g, "KeePass2-TOTP", "u", "pw2")
    o.set_custom_property("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP")
    vorlagen = kp.add_group(g, "Vorlagen")
    kp.add_entry(vorlagen, "Vorlage", "", "")
    import base64
    kp.tree.find("Meta/EntryTemplatesGroup").text = base64.b64encode(vorlagen.uuid.bytes).decode()
    kp.save()
    c = keepass.KeePassClient(str(pfad))
    c.entsperren(PW)
    items = {i["name"]: i for i in c.eintraege()}
    assert items["Verweis"]["login"]["password"] == "Geheim-Ziel-42"
    assert items["KeePass2-TOTP"]["login"]["totp"]
    assert "Vorlage" not in items
    # Datei ohne Meta/RecycleBinUUID
    kp2 = pykeepass.PyKeePass(str(pfad), password=PW)
    meta = kp2.tree.find("Meta")
    for name in ("RecycleBinUUID", "RecycleBinEnabled"):
        k = meta.find(name)
        if k is not None:
            meta.remove(k)
    kp2.save()
    c2 = keepass.KeePassClient(str(pfad))
    c2.entsperren(PW)
    assert len(c2.eintraege()) == 3


def test_sperren_waehrend_schluesselableitung_verwirft(kdbx, monkeypatch):
    """Bildschirmsperre während der (langsamen) Schlüsselableitung: Schlüssel nicht behalten."""
    import pykeepass
    c = keepass.KeePassClient(str(kdbx))
    echt = pykeepass.PyKeePass

    def langsam(*a, **k):
        kp = echt(*a, **k)
        c.sperren()                                       # „Bildschirm gesperrt“ während der KDF
        return kp
    monkeypatch.setattr(pykeepass, "PyKeePass", langsam)
    with pytest.raises(keepass.BwFehler, match="gesperrt"):
        c.entsperren(PW)
    assert not c.entsperrt and c._kp is None
