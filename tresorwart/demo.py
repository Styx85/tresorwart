"""Demo-Modus: erfundene Einträge, kein Tresor, kein bw. Für Screenshots und zum Ausprobieren.

Jedes beliebige Passwort „entsperrt“. Die Passwörter unten sind erfunden bzw.
bekannte Allerwelts-Passwörter, damit die Prüfungen etwas finden.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from tresorwart.i18n import tr


def _item(i, name, user, pw, uris, tage=30, totp=None, passkey=False):
    d = (datetime.now(timezone.utc) - timedelta(days=tage)).isoformat()
    return {"id": f"demo-{i}", "type": 1, "name": name, "creationDate": d,
            "login": {"username": user, "password": pw, "totp": totp, "passwordRevisionDate": d,
                      "fido2Credentials": [{"credentialId": "x"}] if passkey else [],
                      "uris": [{"uri": u} for u in uris]}}


def _eintraege():
    return [
        _item(1, "Sparkasse", "max.muster", "password", ["https://www.sparkasse.de"], 900),
        _item(2, "PayPal", "max@example.com", "Sommer2019!", ["https://www.paypal.com/signin"], 500),
        _item(3, "Gmail", "max.muster@example.net", "Sommer2019!", ["https://accounts.google.com"], 500),
        _item(4, "Netflix", "max@example.com", "Sommer2019!", ["https://www.netflix.com"], 500),
        _item(5, "Amazon", "max@example.com", "qwerty123", ["https://www.amazon.de"], 200),
        _item(6, "GitHub", "maxmuster", "vN7#qL2@pX9!rT4$wK8", ["https://github.com/login"], 40, totp="otpauth://demo"),
        _item(7, "Altes Forum", "maxi", "123456", ["http://forum.example.org"], 2500),
        _item(8, "Router", "admin", "admin", ["http://192.168.0.1"], 1200),
        _item(9, "Dropbox", "max@example.com", "Hund-Katze-Maus-7", ["https://www.dropbox.com"], 450),
        _item(10, "Posteo", "max@example.org", "zL4!mQ8#vR2@kT6&nW", ["https://posteo.de"], 60),
        _item(11, "Bahn", "max@example.com", "Gleis9¾-Express!", ["https://www.bahn.de"], 100, passkey=True),
        _item(12, "Elster", "max.muster", "Steuer2023", ["https://www.elster.de"], 700),
        # Dubletten: eine eindeutige (gleiches Passwort), eine zum Prüfen (anderes Passwort)
        # EN: duplicates: one unambiguous (same password), one for review (different password)
        _item(13, "Dropbox (alt)", "max@example.com", "Hund-Katze-Maus-7", ["https://dropbox.com/login"], 800),
        _item(14, "Amazon (Import)", "max@example.com", "Amazon-alt-2017", ["https://amazon.de"], 1500),
    ]


class DemoClient:
    entsperrt = False

    def status(self):
        time.sleep(0.2)
        return {"status": "locked", "userEmail": "demo@example.com", "serverUrl": "https://demo.invalid"}

    def entsperren(self, _passwort):
        time.sleep(0.4)
        self.entsperrt = True

    def anmelden(self, *_a, **_k):
        self.entsperren(None)

    def server_setzen(self, _url):
        pass

    def starten(self):
        pass

    def abmelden(self):
        self.entsperrt = False

    def synchronisieren(self):
        time.sleep(0.1)

    def eintraege(self):
        if not self.entsperrt:
            raise RuntimeError(tr("gesperrt"))
        return _eintraege()

    def sperren(self):
        self.entsperrt = False

    def beenden(self):
        self.entsperrt = False
