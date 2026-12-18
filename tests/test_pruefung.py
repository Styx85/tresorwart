from datetime import datetime, timedelta, timezone

from tresorwart import modell, pruefung, staerke
from tresorwart.verzeichnis import Passkey, Verzeichnis, ZweiFA

JETZT = datetime(2026, 12, 16, tzinfo=timezone.utc)


def item(i, pw=None, uris=("https://example.com",), totp=None, fido=None, geaendert=None, name=None, benutzer=None):
    return {"id": f"id{i}", "type": 1, "name": name or f"Eintrag {i}",
            "creationDate": (geaendert or JETZT).isoformat().replace("+00:00", "Z"),
            "login": {"username": benutzer or f"max{i}", "password": f"Xk7#pQ2!vLm9@zR4-{i}" if pw is None else pw, "totp": totp, "fido2Credentials": fido or [],
                      "uris": [{"uri": u} for u in uris]}}


def stark(_pw, _h):
    return 4


def test_kein_klartext_im_eintrag_und_liste_geleert():
    items = [item(1, pw="geheim-123")]
    es = modell.aus_bw_liste(items, stark)
    assert items == []
    assert all("geheim-123" not in repr(vars(e)) for e in es)
    assert es[0].pw_sha1 == modell.sha1_hex("geheim-123")


def test_nur_logins():
    es = modell.aus_bw_liste([{"id": "n", "type": 2, "name": "Notiz"}, item(1)], stark)
    assert [e.id for e in es] == ["id1"]


def test_gruen_bei_gutem_passwort():
    es = modell.aus_bw_liste([item(1)], stark)
    pruefung.bewerten(es, lecks={}, jetzt=JETZT)
    assert es[0].ampel == modell.GRUEN and es[0].befunde == []


def test_leck_rot():
    es = modell.aus_bw_liste([item(1, pw="password")], stark)
    pruefung.bewerten(es, lecks={es[0].pw_sha1: 12345}, jetzt=JETZT)
    assert es[0].ampel == modell.ROT
    assert any(b.art == "leck" and "12.345" in b.text for b in es[0].befunde)


def test_leck_abfrage_fehlgeschlagen_nur_info():
    es = modell.aus_bw_liste([item(1)], stark)
    pruefung.bewerten(es, lecks={es[0].pw_sha1: None}, jetzt=JETZT)
    assert es[0].ampel == modell.GRUEN
    assert es[0].befunde[0].art == "leck_unbekannt"


def test_schwach():
    for score, ampel in ((0, modell.ROT), (1, modell.ROT), (2, modell.GELB), (3, modell.GRUEN)):
        es = modell.aus_bw_liste([item(1)], lambda p, h, s=score: s)
        pruefung.bewerten(es, jetzt=JETZT)
        assert es[0].ampel == ampel, score


def test_mehrfach():
    es = modell.aus_bw_liste([item(1, pw="gleich-Xy9!"), item(2, pw="gleich-Xy9!"), item(3)], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert [e.ampel for e in es] == [modell.ROT, modell.ROT, modell.GRUEN]
    assert "2 Einträgen" in es[0].befunde[0].text


def test_alt():
    es = modell.aus_bw_liste([item(1, geaendert=JETZT - timedelta(days=800)),
                              item(2, geaendert=JETZT - timedelta(days=100))], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert es[0].ampel == modell.GELB and "2 Jahren" in es[0].befunde[0].text
    assert es[1].ampel == modell.GRUEN


def test_passwort_revision_hat_vorrang():
    it = item(1, geaendert=JETZT - timedelta(days=900))
    it["login"]["passwordRevisionDate"] = (JETZT - timedelta(days=3)).isoformat()
    es = modell.aus_bw_liste([it], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert es[0].ampel == modell.GRUEN


def test_http_oeffentlich_gelb_lokal_info():
    es = modell.aus_bw_liste([item(1, uris=("http://shop.example.com",)),
                              item(2, uris=("http://192.168.178.1",))], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert es[0].ampel == modell.GELB
    assert es[1].ampel == modell.GRUEN and es[1].befunde[0].art == "lokal_http"


def test_ohne_passwort_grau():
    es = modell.aus_bw_liste([item(1, pw="")], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert es[0].ampel == modell.GRAU


VERZ = Verzeichnis(
    zweifa={"paypal.com": ZweiFA(["sms", "totp"], "https://hilfe.example/2fa", ["payments"]),
            "kleinkram.de": ZweiFA(["totp"], None, ["hobby"]),
            "nur-sms.de": ZweiFA(["sms"], None, ["banking"])},
    passkeys={"paypal.com": Passkey(True, False, None)},
)


def test_2fa_wichtig_rot_sonst_gelb():
    es = modell.aus_bw_liste([item(1, uris=("https://www.paypal.com/signin",)),
                              item(2, uris=("https://kleinkram.de",)),
                              item(3, uris=("https://nur-sms.de",))], stark)
    pruefung.bewerten(es, verz=VERZ, jetzt=JETZT)
    paypal, klein, sms = es
    assert paypal.wichtigkeit == 3 and paypal.ampel == modell.ROT
    b = next(b for b in paypal.befunde if b.art == "2fa")
    assert "Authenticator-App" in b.text and "SMS" not in b.text and b.link == "https://hilfe.example/2fa"
    assert any(b.art == "passkey" for b in paypal.befunde)
    assert klein.wichtigkeit == 1 and klein.ampel == modell.GELB
    assert sms.wichtigkeit == 3 and sms.ampel == modell.GELB  # nur SMS -> nicht rot


def test_2fa_vorhanden_oder_extern():
    es = modell.aus_bw_liste([item(1, uris=("https://paypal.com",), totp="otpauth://x",
                                   fido=[{"credentialId": "c"}]),
                              item(2, uris=("https://paypal.com",))], stark)
    pruefung.bewerten(es, verz=VERZ, einst=pruefung.Einstellungen(zweifa_extern={"id2"}), jetzt=JETZT)
    assert all(b.art not in ("2fa", "passkey") for b in es[0].befunde)
    assert all(b.art != "2fa" for b in es[1].befunde)


def test_sortierung_und_zusammenfassung():
    es = modell.aus_bw_liste([item(1, name="b-normal"), item(2, pw="x", name="a-rot"),
                              item(3, uris=("https://paypal.com",), name="z-wichtig"),
                              item(4, uris=("https://kleinkram.de",), name="c-gelb")],
                             lambda p, h: 0 if p == "x" else 4)
    pruefung.bewerten(es, verz=VERZ, jetzt=JETZT)
    namen = [e.name for e in pruefung.sortiert(es)]
    assert namen == ["z-wichtig", "a-rot", "c-gelb", "b-normal"]
    z = pruefung.zusammenfassung(es)
    assert z["gesamt"] == 4 and z["rot"] == 2 and z["ohne_2fa"] == 2
    assert all(isinstance(v, int) for v in z.values())


def test_staerke_notloesung():
    f = staerke._notloesung
    assert f("password", []) == 0
    assert f("abc", []) == 0
    assert f("Xk7#pQ2!vLm9@zR4", []) >= 3


def test_staerke_zxcvbn_falls_da():
    fn, echt = staerke.bewerter()
    assert fn("password", []) <= 1
    if echt:
        assert fn("correct horse battery staple ist lang", []) >= 3


def test_sortierungen_und_gruppen():
    from datetime import datetime, timedelta, timezone
    from tresorwart import modell, pruefung

    def e(i, name, uri, tage):
        d = (datetime.now(timezone.utc) - timedelta(days=tage)).isoformat()
        return modell.aus_bw_item({"type": 1, "id": str(i), "name": name, "login": {
            "username": "u", "password": "pw", "uris": [{"uri": uri}] if uri else [],
            "passwordRevisionDate": d}}, lambda pw, h: 4)

    es = [e(1, "zeta", "https://b.example", 10), e(2, "Alpha", "https://www.a.example", 2000),
          e(3, "beta", "", 400), e(4, "1Password-Import", "https://login.b.example", 100)]
    assert [x.name for x in pruefung.sortiert(es, "name")] == ["1Password-Import", "Alpha", "beta", "zeta"]
    assert [x.id for x in pruefung.sortiert(es, "seite")] == ["2", "4", "1", "3"]       # ohne Adresse zuletzt
    assert [x.id for x in pruefung.sortiert(es, "alt")] == ["2", "3", "4", "1"]
    assert [x.id for x in pruefung.sortiert(es, "neu")] == ["1", "4", "3", "2"]
    assert [pruefung.gruppe(x, "seite") for x in es] == ["B", "A", "Ohne Adresse", "B"]
    assert [pruefung.gruppe(x, "name") for x in es] == ["Z", "A", "B", "#"]
    assert pruefung.gruppe(es[0], "alt") == "Letzter Monat" and pruefung.gruppe(es[1], "alt") == "Älter als 3 Jahre"
    assert len(pruefung.sortiert(es)) == 4                                               # Standard: Dringlichkeit


def test_dubletten_in_der_liste_und_nicht_als_mehrfach():
    # 1+2: gleiche Seite, gleicher Benutzer, gleiches Passwort → Dublette, kein „mehrfach“
    es = modell.aus_bw_liste([item(1, pw="gleich-Xy9!", benutzer="max"), item(2, pw="gleich-Xy9!", benutzer="max"),
                              item(3, uris=("https://andere.example",), benutzer="max")], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    arten = {e.id: {b.art for b in e.befunde} for e in es}
    assert "dublette" in arten["id1"] and "dublette" in arten["id2"] and "dublette" not in arten["id3"]
    assert "mehrfach" not in arten["id1"]
    assert pruefung.zusammenfassung(es)["dubletten"] == 1
    assert es[0].dubletten[0].tresor_ids == ["id1", "id2"]


def test_mehrfach_bleibt_wenn_anderes_konto_dasselbe_passwort_hat():
    es = modell.aus_bw_liste([item(1, pw="gleich-Xy9!", benutzer="max"), item(2, pw="gleich-Xy9!", benutzer="max"),
                              item(3, pw="gleich-Xy9!", uris=("https://andere.example",))], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert all("mehrfach" in {b.art for b in e.befunde} for e in es)


def test_dubletten_nicht_fuer_organisation():
    a, b = item(1, benutzer="max"), item(2, benutzer="max")
    b["organizationId"] = "org"
    es = modell.aus_bw_liste([a, b], stark)
    pruefung.bewerten(es, jetzt=JETZT)
    assert not any(e.dubletten for e in es)


def test_gruppieren_nach_seite():
    es = modell.aus_bw_liste([item(1, uris=("https://amazon.de",)), item(2, uris=("https://apple.com",)),
                              item(3, uris=("https://www.apple.com",)), item(4, uris=("https://azure.com",))], stark)
    seiten = pruefung.seiten_anzahl(es)
    reihe = pruefung.sortiert(es, "seite")
    assert [e.id for e in reihe] == ["id1", "id4", "id2", "id3"]     # Einzelne zuerst, dann die Gruppe
    assert [pruefung.gruppe(e, "seite", seiten) for e in reihe] == ["A", "A", "apple.com · 2 Einträge",
                                                                    "apple.com · 2 Einträge"]


def test_lange_passwoerter_werden_bewertet():
    f, ist_zx = staerke.bewerter()
    assert f("Xk7#pQ2!vLm9@zR4" * 10, ["max"]) in range(5)        # 160 Zeichen: kein ValueError


def test_kaputter_eintrag_wird_nur_in_der_anzeige_uebersprungen():
    def boese(pw, _h):
        if pw == "boese":
            raise ValueError("darf nicht in die Meldung")
        return 4
    u: list[str] = []
    es = modell.aus_bw_liste([item(1), item(2, pw="boese")], boese, u)
    assert [e.id for e in es] == ["id1"] and len(u) == 1
    assert u[0].startswith("ValueError @") and "darf nicht" not in u[0]
    import pytest
    with pytest.raises(ValueError):
        modell.aus_bw_liste([item(2, pw="boese")], boese)


def test_dubletten_gruppen_und_eindeutig():
    from tresorwart import abgleich

    def leer(i):
        it = item(i, pw="a-Xy9!", uris=("https://leer.example",))
        it["login"]["username"] = ""
        return it
    es = modell.aus_bw_liste([item(1, pw="gleich-Xy9!", benutzer="max", geaendert=JETZT - timedelta(days=9)),
                              item(2, pw="gleich-Xy9!", benutzer="max"),
                              item(3, pw="anders-Xy9!", benutzer="moritz"),
                              item(4, pw="nochmal-Xy9!", benutzer="moritz"),
                              leer(5), leer(6),
                              item(7, pw="x-Xy9!", benutzer="max", uris=("https://andere.example",))], stark)
    gr = {tuple(e.id for e in g): abgleich.eindeutig(g) for g in abgleich.dubletten_gruppen(es)}
    assert gr == {("id2", "id1"): True,            # jüngster zuerst, gleiches Passwort
                  ("id4", "id3"): False,           # verschiedene Passwörter → prüfen
                  ("id6", "id5"): False}           # ohne Benutzer → prüfen (können verschiedene Konten sein)


def test_merkmale_ohne_inhalt():
    it = item(1, benutzer="max")
    it["notes"] = "GEHEIME NOTIZ"
    it["fields"] = [{"name": "PIN", "value": "1234", "type": 1}]
    e = modell.aus_bw_liste([it], stark)[0]
    assert e.hat_notizen and e.hat_felder and not e.hat_anhang
    assert "GEHEIME" not in repr(vars(e)) and "1234" not in repr(vars(e))


def test_toast_text_ohne_markup():
    import gi
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from tresorwart.zeilen import toast_text
    t = toast_text("„1&1 <b>“ zusammengeführt", timeout=3)
    assert t.get_title() == "„1&1 <b>“ zusammengeführt" and not t.get_use_markup()
