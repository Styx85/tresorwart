"""Zufallspasswörter (Modul `secrets`)."""

from __future__ import annotations

import secrets
import string

from tresorwart.i18n import tr

# Sonderzeichen, die fast alle Webseiten akzeptieren
SONDERZEICHEN = "-_.!#%+=?@"
_KLASSEN = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SONDERZEICHEN)


def erzeugen(laenge: int = 20) -> str:
    if laenge < len(_KLASSEN):
        raise ValueError(tr("zu kurz"))
    alle = "".join(_KLASSEN)
    while True:
        pw = "".join(secrets.choice(alle) for _ in range(laenge))
        if all(any(c in k for c in pw) for k in _KLASSEN) and pw[0].isalnum() and pw[-1].isalnum():
            return pw
