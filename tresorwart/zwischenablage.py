"""Passwort in die Zwischenablage legen und nach 30 s wieder löschen."""

from __future__ import annotations

from gi.repository import Gdk, GLib

LOESCHEN_NACH_S = 30


class GeheimeAblage:
    def __init__(self, display: Gdk.Display):
        self._ablage = display.get_clipboard()
        self._anbieter: Gdk.ContentProvider | None = None
        self._zeitgeber = 0

    def setzen(self, text: str) -> None:
        daten = GLib.Bytes.new(text.encode("utf-8"))
        anbieter = Gdk.ContentProvider.new_union([
            Gdk.ContentProvider.new_for_bytes("text/plain;charset=utf-8", daten),
            Gdk.ContentProvider.new_for_bytes("text/plain", daten),
            # Hinweis für Zwischenablage-Verläufe (KDE-Konvention, von einigen GNOME-Erweiterungen beachtet)
            Gdk.ContentProvider.new_for_bytes("x-kde-passwordManagerHint", GLib.Bytes.new(b"secret")),
        ])
        self._ablage.set_content(anbieter)
        self._anbieter = anbieter
        if self._zeitgeber:
            GLib.source_remove(self._zeitgeber)
        self._zeitgeber = GLib.timeout_add_seconds(LOESCHEN_NACH_S, self._abgelaufen)

    def _abgelaufen(self) -> bool:
        self._zeitgeber = 0
        self.leeren()
        return GLib.SOURCE_REMOVE

    def leeren(self) -> None:
        """Löscht nur, wenn die Zwischenablage noch unser Passwort hält."""
        if self._zeitgeber:
            GLib.source_remove(self._zeitgeber)
            self._zeitgeber = 0
        if self._anbieter is not None and self._ablage.get_content() is self._anbieter:
            self._ablage.set_content(None)
        self._anbieter = None
