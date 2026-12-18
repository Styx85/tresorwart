"""Passwortstärke über zxcvbn (Skala 0–4), mit grober Notlösung falls nicht installiert."""

from __future__ import annotations

import math
import string

_HAEUFIG = {
    "password", "passwort", "123456", "12345678", "123456789", "qwertz", "qwerty",
    "hallo", "hallo123", "letmein", "admin", "welcome", "iloveyou", "geheim",
}


def _notloesung(pw: str, _hinweise: list[str]) -> int:
    if pw.lower() in _HAEUFIG or len(set(pw)) <= 2:
        return 0
    zeichen = 0
    if any(c in string.ascii_lowercase for c in pw):
        zeichen += 26
    if any(c in string.ascii_uppercase for c in pw):
        zeichen += 26
    if any(c in string.digits for c in pw):
        zeichen += 10
    if any(not c.isalnum() for c in pw):
        zeichen += 33
    bits = len(pw) * math.log2(max(zeichen, 2))
    for grenze, score in ((28, 0), (36, 1), (60, 2), (80, 3)):
        if bits < grenze:
            return score
    return 4


ZXCVBN_MAX = 72


def bewerter():
    """Liefert (funktion(pw, hinweise) -> 0..4, ist_zxcvbn)."""
    try:
        from zxcvbn import zxcvbn  # type: ignore
    except ImportError:
        return _notloesung, False

    def _zx(pw: str, hinweise: list[str]) -> int:
        # zxcvbn lehnt mehr als 72 Zeichen ab (ValueError) und wird bei langen Eingaben langsam;
        # 72 Zeichen reichen zur Bewertung.
        # EN: zxcvbn rejects more than 72 characters (ValueError) and gets slow on long input;
        # 72 characters are enough to rate it.
        return int(zxcvbn(pw[:ZXCVBN_MAX], user_inputs=hinweise[:10])["score"])

    return _zx, True
