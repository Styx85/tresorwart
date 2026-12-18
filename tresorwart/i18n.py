"""Übersetzungen (gettext).

Die Texte im Code sind (noch) Deutsch und dienen als msgid. Übersetzungen liegen als
po/<sprache>.po im Repo und werden nach tresorwart/locale/<sprache>/LC_MESSAGES/tresorwart.mo
übersetzt (po/aktualisieren.sh, install.sh).

Sprachwahl wie bei gettext üblich (LANGUAGE, LC_ALL, LC_MESSAGES, LANG). Deutsch braucht keinen
Katalog. Für eine Sprache ohne Übersetzung gilt Englisch statt Deutsch – Englisch versteht die
Mehrheit der Nutzer eher.

Die Funktionen heißen tr/ntr statt _/ngettext: „_“ ist im Code oft ein Wegwerf-Parameter
(lambda _: …), der eine globale Übersetzungsfunktion verdecken würde.
"""

from __future__ import annotations

import gettext
import os
from pathlib import Path

DOMAIN = "tresorwart"
QUELLSPRACHE = "de"


def _katalogordner() -> Path | None:
    eigen = Path(__file__).resolve().parent / "locale"
    return eigen if eigen.is_dir() else None


def gewuenschte_sprachen() -> list[str]:
    """Sprachen in der Reihenfolge der Umgebung, z. B. ['fr_FR', 'fr', 'en']."""
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        wert = os.environ.get(var)
        if wert:
            break
    else:
        wert = "C"
    sprachen: list[str] = []
    for teil in wert.split(":"):
        teil = teil.split(".")[0].split("@")[0]
        if not teil or teil in ("C", "POSIX"):
            continue
        for s in (teil, teil.split("_")[0]):
            if s not in sprachen:
                sprachen.append(s)
    return sprachen


def _laden(sprachen: list[str] | None = None) -> gettext.NullTranslations:
    ordner = _katalogordner()
    for s in (gewuenschte_sprachen() if sprachen is None else sprachen):
        if s.split("_")[0] == QUELLSPRACHE:
            return gettext.NullTranslations()          # Texte im Code sind schon Deutsch
        try:
            return gettext.translation(DOMAIN, localedir=ordner, languages=[s])
        except OSError:
            continue
    try:
        return gettext.translation(DOMAIN, localedir=ordner, languages=["en"])
    except OSError:
        return gettext.NullTranslations()


_katalog = _laden()


def sprache_setzen(sprachen: list[str] | None) -> None:
    """Nur für Tests/Werkzeuge: Katalog neu wählen (None = aus der Umgebung)."""
    global _katalog
    _katalog = _laden(sprachen)


def tr(text: str) -> str:
    return _katalog.gettext(text)


def ntr(einzahl: str, mehrzahl: str, n: int) -> str:
    return _katalog.ngettext(einzahl, mehrzahl, n)


def ptr(kontext: str, text: str) -> str:
    """Übersetzen mit Kontext, für kurze mehrdeutige Wörter („Öffnen“ als Knopf vs. Zustand)."""
    return _katalog.pgettext(kontext, text)


def zahl(n: int) -> str:
    """Ganze Zahl mit Tausender-Trennzeichen der Oberflächensprache (5.309 / 5,309)."""
    # Übersetzer: nur das Tausender-Trennzeichen für große Zahlen (Englisch: „,“)
    trenner = ptr("Tausender-Trennzeichen", ".")
    return f"{n:,}".replace(",", trenner)
