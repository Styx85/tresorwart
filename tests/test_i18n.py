"""Sprachwahl der Übersetzungen."""

import shutil
import subprocess

import pytest

from tresorwart import i18n


def test_gewuenschte_sprachen(monkeypatch):
    for v in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        monkeypatch.delenv(v, raising=False)
    assert i18n.gewuenschte_sprachen() == []
    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    assert i18n.gewuenschte_sprachen() == ["fr_FR", "fr"]
    monkeypatch.setenv("LANGUAGE", "de_AT:en")
    assert i18n.gewuenschte_sprachen() == ["de_AT", "de", "en"]


@pytest.mark.skipif(not shutil.which("msgfmt"), reason="gettext fehlt")
def test_sprachwahl_mit_englisch_als_rueckfall(tmp_path, monkeypatch):
    ziel = tmp_path / "en" / "LC_MESSAGES"
    ziel.mkdir(parents=True)
    po = tmp_path / "en.po"
    po.write_text('msgid ""\nmsgstr "Content-Type: text/plain; charset=UTF-8\\n'
                  'Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
                  'msgid "Sperren"\nmsgstr "Lock"\n\n'
                  'msgid "{n} Eintrag"\nmsgid_plural "{n} Einträge"\nmsgstr[0] "{n} entry"\nmsgstr[1] "{n} entries"\n',
                  encoding="utf-8")
    subprocess.run(["msgfmt", "-o", str(ziel / "tresorwart.mo"), str(po)], check=True)
    monkeypatch.setattr(i18n, "_katalogordner", lambda: tmp_path)
    try:
        i18n.sprache_setzen(["en"])
        assert i18n.tr("Sperren") == "Lock" and i18n.ntr("{n} Eintrag", "{n} Einträge", 3) == "{n} entries"
        i18n.sprache_setzen(["fr_FR", "fr"])                 # keine französische Übersetzung → Englisch
        assert i18n.tr("Sperren") == "Lock"
        i18n.sprache_setzen(["de_DE", "de", "en"])           # Deutsch = Quelltexte
        assert i18n.tr("Sperren") == "Sperren" and i18n.ntr("{n} Eintrag", "{n} Einträge", 1) == "{n} Eintrag"
        assert i18n.tr("Unbekannt") == "Unbekannt"
    finally:
        monkeypatch.undo()
        i18n.sprache_setzen(["de"])


def test_zahl_deutsch():
    assert i18n.zahl(5309) == "5.309" and i18n.zahl(42) == "42"
