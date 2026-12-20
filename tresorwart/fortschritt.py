"""Leiste unten im Fenster, solange etwas in einen Tresor geschrieben wird.
EN: bar at the bottom of the window while something is being written to a vault."""
from __future__ import annotations

from gi.repository import Adw, GLib, Gtk

from tresorwart.i18n import tr, zahl


class Fortschritt(Gtk.Revealer):
    def __init__(self):
        super().__init__(transition_type=Gtk.RevealerTransitionType.SLIDE_UP)
        self._gesamt, self._puls, self._abbrechen = 0, 0, None
        self.text = Gtk.Label(xalign=0, hexpand=True, wrap=True)
        self.knopf = Gtk.Button(label=tr("Abbrechen"), valign=Gtk.Align.CENTER, css_classes=["flat"])
        self.knopf.connect("clicked", lambda *_: self._abbruch())
        self.balken = Gtk.ProgressBar(hexpand=True)
        oben = Gtk.Box(spacing=12)
        oben.append(Adw.Spinner(width_request=20, height_request=20, valign=Gtk.Align.CENTER))
        oben.append(self.text)
        oben.append(self.knopf)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_start=12, margin_end=12,
                      margin_top=8, margin_bottom=10)
        box.append(oben)
        box.append(self.balken)
        self.set_child(box)

    def starten(self, titel: str, gesamt: int = 0, abbrechen=None) -> None:
        """gesamt < 2: kein Zähler, der Balken läuft nur hin und her."""
        self.beenden()
        self._titel, self._gesamt, self._abbrechen = titel, gesamt, abbrechen
        self.text.set_label(titel)
        self.knopf.set_visible(abbrechen is not None)
        self.knopf.set_sensitive(True)
        self.balken.set_fraction(0)
        if gesamt < 2:
            self._puls = GLib.timeout_add(150, self._pulsieren)
        self.set_reveal_child(True)

    def schritt(self, nr: int) -> None:
        if self._gesamt < 2 or not self.get_reveal_child():
            return
        self.text.set_label(tr("{titel} {n} von {gesamt}").format(
            titel=self._titel, n=zahl(min(nr, self._gesamt)), gesamt=zahl(self._gesamt)))
        self.balken.set_fraction(min(1.0, (nr - 1) / self._gesamt))

    def beenden(self) -> None:
        if self._puls:
            GLib.source_remove(self._puls)
            self._puls = 0
        self._abbrechen = None
        self.set_reveal_child(False)

    def _pulsieren(self) -> bool:
        self.balken.pulse()
        return True

    def _abbruch(self) -> None:
        if self._abbrechen is not None:
            self.knopf.set_sensitive(False)
            self.text.set_label(tr("Breche ab …"))
            self._abbrechen()
