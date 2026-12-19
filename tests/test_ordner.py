from types import SimpleNamespace

from tresorwart import ordner


def e(i, name, *uris, o="", geteilt=False):
    from tresorwart.modell import Eintrag
    return Eintrag(id=str(i), name=name, benutzer="u", uris=list(uris), hat_passwort=True, pw_sha1="X",
                   staerke=3, pw_geaendert=None, hat_totp=False, hat_passkey=False, ordner=o, geteilt=geteilt)


def test_grundauswahl_und_genauigkeit():
    r = ordner.grundauswahl()
    assert ordner.vorschlag(e(1, "x", "https://www.sparkasse.de/login"), r) == "Banken & Finanzen"
    assert ordner.vorschlag(e(2, "x", "https://aws.amazon.com"), r) == "Arbeit & Entwicklung"
    assert ordner.vorschlag(e(3, "x", "https://www.amazon.de"), r) == "Einkaufen"
    assert ordner.vorschlag(e(4, "Router", "http://192.168.1.1"), r) == "Heimnetz & Geräte"
    assert ordner.vorschlag(e(5, "Preise", "https://preisvergleich.example"), r) is None
    assert ordner.vorschlag(e(6, "Volksbank Mitte", "https://example.org"), r) == "Banken & Finanzen"


def test_standorte_schlagen_lokal():
    r = ordner.regeln_aus([{"ordner": "Heimnetz & Geräte", "muster": ["@lokal"]},
                           {"ordner": "Heimnetz & Geräte/Zuhause", "muster": ["192.168.10.0/24", "home.example"]},
                           {"ordner": "Heimnetz & Geräte/Büro", "muster": ["192.168.20.0/24"]}])
    assert ordner.vorschlag(e(1, "NAS", "https://192.168.10.5:5001"), r) == "Heimnetz & Geräte/Zuhause"
    assert ordner.vorschlag(e(2, "HA", "https://ha.home.example"), r) == "Heimnetz & Geräte/Zuhause"
    assert ordner.vorschlag(e(3, "Drucker", "http://192.168.20.9"), r) == "Heimnetz & Geräte/Büro"
    assert ordner.vorschlag(e(4, "Kamera", "http://cam.local"), r) == "Heimnetz & Geräte"


def test_vorschlaege_nur_ohne_oder_import_ordner():
    r = ordner.grundauswahl()
    es = [e(1, "a", "https://paypal.com"), e(2, "b", "https://paypal.com", o="Firefox Import"),
          e(3, "c", "https://paypal.com", o="Privat"), e(4, "d", "https://paypal.com", geteilt=True)]
    assert ordner.vorschlaege(es, r) == {"1": "Banken & Finanzen", "2": "Banken & Finanzen"}
    assert ordner.ist_import_ordner("Imported from Chrome") and not ordner.ist_import_ordner("Privat")
    assert ordner.regeln_aus([]) and ordner.regeln_aus([{"ordner": " ", "muster": []}]) == []
    for name in ("Knowledge", "Kooperation", "Wichtig/Important", "Safari-Reisen", "?"):
        assert not ordner.ist_import_ordner(name), name
    assert ordner.ist_import_ordner("Firefox Import") and ordner.ist_import_ordner("Imported")
    assert not ordner.ohne_ordner(e(9, "x", o="?"))


def test_genauigkeit_ip_und_woerter_im_heimnetz():
    r = ordner.regeln_aus([{"ordner": "A", "muster": ["192.168.0.0/16"]}, {"ordner": "B", "muster": ["192.168.1.5"]},
                           {"ordner": "C", "muster": ["192.168.7."]}, {"ordner": "Bank", "muster": ["broker"]},
                           {"ordner": "Heim", "muster": ["@lokal"]}])
    assert ordner.vorschlag(e(1, "x", "http://192.168.1.5"), r) == "B"
    assert ordner.vorschlag(e(2, "x", "http://192.168.1.6"), r) == "A"
    assert ordner.vorschlag(e(3, "x", "http://192.168.7.9"), r) == "C"
    assert ordner.vorschlag(e(4, "MQTT Broker", "http://mqtt.local"), r) == "Heim"
    assert ordner.vorschlag(e(5, "Broker", "https://broker.example"), r) == "Bank"


def test_ergebnis_ordner_beim_zusammenfuehren():
    r = ordner.regeln_aus([{"ordner": "Einkaufen", "muster": ["laden.example"]}])
    es = [e(1, "Laden", "https://laden.example"), e(2, "x")]
    opt, k, vor = ordner.ergebnis_wahl([("1", "f-i", "Firefox Import"), ("2", "", "")], es, r, ["Einkaufen", "Bank"])
    assert opt[k] == ("Einkaufen", "pfad", "Einkaufen") and vor
    assert [o[0] for o in opt] == ["Firefox Import", "Einkaufen", "Bank", ""]
    # ein echter Ordner geht vor, auch wenn er am anderen Eintrag hängt
    opt, k, vor = ordner.ergebnis_wahl([("1", "f-i", "Firefox Import"), ("2", "f-b", "Bank")], es, r, ["Bank"])
    assert opt[k] == ("Bank", "eintrag", "2") and not vor and [o[0] for o in opt].count("Bank") == 1
    # kein Treffer: Import-Ordner bzw. ohne Ordner bleibt; unbekannter Ordner („…“) wird nie ersetzt
    assert ordner.ergebnis_wahl([("2", "f-i", "Firefox Import")], es[1:], r, [])[1:] == (0, False)
    opt, k, _ = ordner.ergebnis_wahl([("2", "", "")], es[1:], r, ["Bank"])
    assert opt[k] == ("", "pfad", "")
    opt, k, vor = ordner.ergebnis_wahl([("1", "f-z", "")], es, r, ["Einkaufen"])
    assert opt[k] == ("…", "eintrag", "1") and not vor
    assert ordner.ziele([e(3, "y", o="?"), e(4, "z", o="Privat")], r) == ["Einkaufen", "Privat"]


def test_vorschlaege_fuer_grossen_tresor_schnell():
    """Früher wurden alle Muster je Eintrag einzeln geprüft: Sekunden Stillstand bei >2000 Einträgen.
    Gezählt statt gestoppt, damit der Test nicht von der Rechnerlast abhängt."""
    class Zaehl(str):
        n = 0

        def lower(self):
            Zaehl.n += 1
            return str.lower(self)
    regeln = [ordner.Regel(r.ordner, [Zaehl(m) for m in r.muster]) for r in ordner.grundauswahl()]
    es = [e(i, f"Seite {i}", f"https://www.seite{i}.example") for i in range(500)]
    ordner.vorschlaege(es, regeln)
    assert Zaehl.n == sum(len(r.muster) for r in regeln)            # jedes Muster nur einmal aufbereitet
