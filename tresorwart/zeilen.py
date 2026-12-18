"""Listenzeilen mit fremdem Text (Namen, Adressen, Benutzer) – nie als Markup lesen.
EN: list rows with foreign text (names, addresses, users) – never parsed as markup.

`Adw.ActionRow(title=…, subtitle=…, use_markup=False)` reicht nicht: PyGObject setzt die
Eigenschaften in Aufrufreihenfolge, der Text wird also noch als Markup gelesen, bevor
use_markup greift („&“ in einer Adresse → Warnung, Text fehlt).
EN: passing use_markup=False in the constructor is not enough: PyGObject sets properties in
call order, so the text is still parsed as markup before use_markup applies.
"""
from __future__ import annotations

from gi.repository import Adw


def textzeile(klasse=Adw.ActionRow, title: str = "", subtitle: str = "", **kw):
    r = klasse(use_markup=False, **kw)
    r.set_title(title)
    r.set_subtitle(subtitle)
    return r


def toast_text(title: str = "", **kw) -> Adw.Toast:
    """Toast mit fremdem Text (z. B. Eintragsnamen mit „&“) – nie als Markup lesen, sonst bleibt er leer.
    EN: toast with foreign text – never parsed as markup, otherwise it stays blank."""
    t = Adw.Toast(**kw)
    t.set_use_markup(False)
    t.set_title(title)
    return t
