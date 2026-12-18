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
