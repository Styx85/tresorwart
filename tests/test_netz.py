import json
import os
import time

from tresorwart import hibp, modell, verzeichnis


def test_hibp_nur_praefix_und_padding():
    h = modell.sha1_hex("password")  # 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    gesehen = []

    def abrufen(praefix):
        gesehen.append(praefix)
        return ("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n"
                "0000000000000000000000000000000000A:0\r\n")

    p = hibp.HibpPruefer(abrufen)
    assert p.pruefe([h, h]) == {h: 9659365}
    assert gesehen == ["5BAA6"]
    assert all(len(x) == 5 for x in gesehen)
    p.pruefe([h])
    assert gesehen == ["5BAA6"]  # zwischengespeichert


def test_hibp_padding_zeile_zaehlt_nicht():
    assert hibp.zaehle_in_antwort("ABC:0\nDEF:3", "abc") == 0
    assert hibp.zaehle_in_antwort("ABC:0\nDEF:3", "DEF") == 3
    assert hibp.zaehle_in_antwort("ABC:0", "XYZ") == 0


def test_hibp_fehler_ergibt_none():
    def kaputt(_):
        raise OSError("kein Netz")

    h = modell.sha1_hex("x")
    assert hibp.HibpPruefer(kaputt).pruefe([h]) == {h: None}


def test_hibp_kopfzeilen():
    assert hibp.KOPF["Add-Padding"] == "true"


ZWEIFA = [["PayPal", {"domain": "paypal.com", "tfa": ["sms", "totp"], "additional-domains": ["paypal.de"],
                      "documentation": "https://www.paypal.com/2fa", "keywords": ["payments"]}],
          ["Ohne", {"domain": "ohne.de", "keywords": ["other"]}],
          ["Böse", {"domain": "boese.de", "tfa": ["totp"], "documentation": "javascript:alert(1)"}]]
PASSKEYS = {"paypal.com": {"passwordless": "allowed", "documentation": "https://pp/doc"}, "mfa.de": {"mfa": "allowed"}}


def test_parse_verzeichnisse():
    z = verzeichnis.parse_2fa_v3(ZWEIFA)
    assert z["paypal.de"].methoden == ["sms", "totp"]
    assert z["ohne.de"].methoden == []
    assert z["boese.de"].anleitung is None  # nur https-Links
    p = verzeichnis.parse_passkeys(PASSKEYS)
    assert p["paypal.com"].ohne_passwort and not p["paypal.com"].als_zweiter_faktor
    assert p["mfa.de"].als_zweiter_faktor
    assert verzeichnis.parse_2fa_v3({"kaputt": 1}) == {}


def test_verzeichnis_cache_woechentlich(tmp_path):
    aufrufe = []

    def abrufen(url):
        aufrufe.append(url)
        return json.dumps(ZWEIFA if "2fa.directory/v3" in url else PASSKEYS).encode()

    v = verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    assert v.geladen and len(aufrufe) == 2
    verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    assert len(aufrufe) == 2  # aus dem Cache
    alt = time.time() - 8 * 24 * 3600
    for f in tmp_path.iterdir():
        os.utime(f, (alt, alt))
    verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    assert len(aufrufe) == 4  # veraltet -> neu geholt


def test_verzeichnis_alter_stand_bei_netzfehler(tmp_path):
    (tmp_path / "2fa-v3-all.json").write_text(json.dumps(ZWEIFA))
    alt = time.time() - 30 * 24 * 3600
    os.utime(tmp_path / "2fa-v3-all.json", (alt, alt))

    def kaputt(_):
        raise OSError

    v = verzeichnis.Verzeichnis.laden(tmp_path, kaputt)
    assert "paypal.com" in v.zweifa and v.passkeys == {}


def test_alias_gmail_auf_google():
    v = verzeichnis.Verzeichnis(zweifa=verzeichnis.parse_2fa_v3(
        [["Gmail", {"domain": "mail.google.com", "tfa": ["totp"], "additional-domains": ["gmail.com"]}]]))
    assert v.zweifa_fuer(["google.com"], ["accounts.google.com"]).methoden == ["totp"]
    assert v.zweifa_fuer(["youtube.com"], ["www.youtube.com"]).methoden == ["totp"]
    assert v.zweifa_fuer(["gmail.com"], []).methoden == ["totp"]


def test_verzeichnis_falsche_struktur_wird_nicht_gespeichert(tmp_path):
    def abrufen(url):
        return b'{"error": "rate limited"}' if "2fa.directory/v3" in url else json.dumps(PASSKEYS).encode()

    v = verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    assert v.zweifa == {} and not (tmp_path / "2fa-v3-all.json").exists()
    assert v.passkeys


def test_verzeichnis_zeit_in_zukunft_gilt_als_veraltet(tmp_path):
    aufrufe = []

    def abrufen(url):
        aufrufe.append(url)
        return json.dumps(ZWEIFA if "2fa.directory/v3" in url else PASSKEYS).encode()

    verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    zukunft = time.time() + 365 * 24 * 3600
    for f in tmp_path.iterdir():
        os.utime(f, (zukunft, zukunft))
    verzeichnis.Verzeichnis.laden(tmp_path, abrufen)
    assert len(aufrufe) == 4
