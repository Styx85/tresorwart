import string

import pytest

from tresorwart import passwort


def test_erzeugen():
    for _ in range(200):
        pw = passwort.erzeugen(20)
        assert len(pw) == 20
        assert any(c in string.ascii_lowercase for c in pw)
        assert any(c in string.ascii_uppercase for c in pw)
        assert any(c in string.digits for c in pw)
        assert any(c in passwort.SONDERZEICHEN for c in pw)
        assert pw[0].isalnum() and pw[-1].isalnum()
    assert len({passwort.erzeugen() for _ in range(50)}) == 50


def test_zu_kurz():
    with pytest.raises(ValueError):
        passwort.erzeugen(3)
