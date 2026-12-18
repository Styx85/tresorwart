"""Anwendung und Kommandozeile."""

from __future__ import annotations

import argparse
import os
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, Gtk  # noqa: E402

from tresorwart import APP_ID, VERSION  # noqa: E402
from tresorwart.einstellungen import Profil, entwicklung_setzen, profil_pruefen, start_profil  # noqa: E402
from tresorwart.i18n import tr  # noqa: E402
from tresorwart.verzeichnis import QUELLENHINWEIS  # noqa: E402


class App(Adw.Application):
    def __init__(self, profil: str | None = None, demo: bool = False):
        # Normal: eine Instanz, Konten wechselt man im Fenster.
        # --profil (Entwicklung/Test) bekommt eine eigene Instanz – Test und echt nie im selben Fenster.
        app_id = APP_ID if profil is None else f"{APP_ID}.{profil.replace('-', '_')}"
        super().__init__(application_id=app_id, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.profil_name = profil
        self.demo = demo
        self.fenster = None
        ueber = Gio.SimpleAction(name="ueber")
        ueber.connect("activate", self._ueber)
        self.add_action(ueber)
        self.set_accels_for_action("win.neu", ["<Ctrl>r", "F5"])
        self.set_accels_for_action("window.close", ["<Ctrl>w"])

    def do_activate(self):
        from tresorwart.fenster import Fenster

        if self.fenster is None:
            if not self.demo:
                try:
                    from tresorwart.bereinigen import alte_sicherungen_loeschen
                    alte_sicherungen_loeschen()     # Sicherungen gelöschter Zugänge nicht ewig behalten
                except OSError:
                    pass
            # Demo nie mit einem echten Konto verknüpfen (sonst landen Demo-Einstellungen dort)
            name = "demo" if self.demo else (self.profil_name or start_profil())
            self.fenster = Fenster(self, Profil.laden(name), demo=self.demo,
                                   wechseln=self.profil_name is None)
        self.fenster.present()

    def _ueber(self, *_):
        d = Adw.AboutDialog(application_name="Tresorwart", application_icon=APP_ID, version=VERSION,
                            developer_name="Styx85", license_type=Gtk.License.GPL_3_0,
                            website="https://github.com/Styx85/tresorwart",
                            issue_url="https://github.com/Styx85/tresorwart/issues",
                            comments=tr("Hält den Passwort-Tresor gesund: Lecks, schwache und doppelte "
                                        "Passwörter, fehlende 2FA – wichtigste Konten zuerst.") + "\n\n"
                                     + QUELLENHINWEIS)
        d.present(self.fenster)


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="tresorwart", description=tr("Tresorwart – Passwort-Gesundheit für Bitwarden und Vaultwarden"))
    p.add_argument("--profil", help=tr("nur dieses Konto (Entwicklung/Test), eigene Instanz ohne Kontowechsel"))
    p.add_argument("--demo", action="store_true", help=tr("Demo mit erfundenen Einträgen, ohne Tresor"))
    args, rest = p.parse_known_args(argv[1:])
    if args.demo:
        args.profil = "demo"
    if args.profil is not None:
        try:
            profil_pruefen(args.profil)
        except ValueError as e:
            p.error(str(e))
        entwicklung_setzen()          # eigene Ordner: nie mit den normalen Konten vermischt
    elif not args.demo and os.environ.pop("TRESORWART_BW_DATEN", None):
        print("tresorwart: " + tr("TRESORWART_BW_DATEN gilt nur mit --profil – ignoriert"), file=sys.stderr)
    return App(args.profil, demo=args.demo).run([argv[0], *rest])


def main_cli() -> int:
    import sys as _sys
    return main(_sys.argv)
