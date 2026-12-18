"""Automatisch sperren: Bildschirmsperre, Ruhezustand, Leerlauf (System und App)."""

from __future__ import annotations

import os
import time
from typing import Callable

from gi.repository import Gio, GLib

from tresorwart.i18n import tr


class AutoSperre:
    def __init__(self, sperren: Callable[[str], None], leerlauf_min: int = 5, app_leerlauf_min: int = 15):
        self._sperren = sperren
        self._leerlauf_ms = max(1, leerlauf_min) * 60_000
        self._app_leerlauf_s = max(1, app_leerlauf_min) * 60
        self._letzte_aktivitaet = time.monotonic()
        self._abos: list[tuple[Gio.DBusConnection, int]] = []
        self._zeitgeber = 0
        self._sperr_fd: int | None = None   # logind-Verzögerung: Ruhezustand wartet, bis gesperrt ist
        self._sitzungsbus = None
        self.aktiv = False

    def starten(self) -> None:
        self.aktiv = True
        self._letzte_aktivitaet = time.monotonic()
        try:
            sitzung = Gio.bus_get_sync(Gio.BusType.SESSION)
            self._abos.append((sitzung, sitzung.signal_subscribe(
                None, "org.gnome.ScreenSaver", "ActiveChanged", "/org/gnome/ScreenSaver", None,
                Gio.DBusSignalFlags.NONE, self._bildschirmschoner)))
            self._sitzungsbus = sitzung
        except GLib.Error:
            self._sitzungsbus = None
        try:
            system = Gio.bus_get_sync(Gio.BusType.SYSTEM)
            self._abos.append((system, system.signal_subscribe(
                "org.freedesktop.login1", "org.freedesktop.login1.Session", "Lock", self._sitzungspfad(system),
                None, Gio.DBusSignalFlags.NONE, lambda *a: self._ausloesen(tr("Sitzung gesperrt")))))
            self._abos.append((system, system.signal_subscribe(
                "org.freedesktop.login1", "org.freedesktop.login1.Manager", "PrepareForSleep",
                "/org/freedesktop/login1", None, Gio.DBusSignalFlags.NONE, self._schlaf)))
            self._verzoegerung_holen(system)
        except GLib.Error:
            pass
        self._zeitgeber = GLib.timeout_add_seconds(15, self._pruefen)

    def anhalten(self) -> None:
        self.aktiv = False
        for bus, abo in self._abos:
            bus.signal_unsubscribe(abo)
        self._abos.clear()
        if self._zeitgeber:
            GLib.source_remove(self._zeitgeber)
            self._zeitgeber = 0
        if self._sperr_fd is not None:
            os.close(self._sperr_fd)   # Ruhezustand darf weiterlaufen
            self._sperr_fd = None

    @staticmethod
    def _sitzungspfad(system) -> str | None:
        """D-Bus-Pfad der eigenen logind-Sitzung (nur deren Lock-Signal zählt)."""
        try:
            erg = system.call_sync("org.freedesktop.login1", "/org/freedesktop/login1",
                                   "org.freedesktop.login1.Manager", "GetSessionByPID",
                                   GLib.Variant("(u)", (os.getpid(),)), GLib.VariantType("(o)"),
                                   Gio.DBusCallFlags.NONE, 2000, None)
            return erg.unpack()[0]
        except GLib.Error:
            return None

    def _verzoegerung_holen(self, system) -> None:
        try:
            erg, fds = system.call_with_unix_fd_list_sync(
                "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "Inhibit",
                GLib.Variant("(ssss)", ("sleep", "Tresorwart", tr("Tresor vor dem Ruhezustand sperren"), "delay")),
                GLib.VariantType("(h)"), Gio.DBusCallFlags.NONE, 2000, None, None)
        except GLib.Error:
            return
        alle = fds.steal_fds() if fds else []
        idx = erg.unpack()[0]
        for i, fd in enumerate(alle):
            if i == idx:
                self._sperr_fd = fd
            else:
                os.close(fd)

    def aktivitaet(self) -> None:
        self._letzte_aktivitaet = time.monotonic()

    def _ausloesen(self, grund: str) -> None:
        """Erst sperren (der Rückruf ruft anhalten() auf), dann sicherheitshalber selbst anhalten."""
        if self.aktiv:
            self.aktiv = False
            try:
                self._sperren(grund)
            finally:
                self.anhalten()

    def _bildschirmschoner(self, _bus, _sender, _pfad, _iface, _signal, param) -> None:
        if param.unpack()[0]:
            self._ausloesen(tr("Bildschirm gesperrt"))

    def _schlaf(self, _bus, _sender, _pfad, _iface, _signal, param) -> None:
        if param.unpack()[0]:
            self._ausloesen(tr("Ruhezustand"))

    def _system_leerlauf_ms(self) -> int | None:
        if not self._sitzungsbus:
            return None
        try:
            erg = self._sitzungsbus.call_sync(
                "org.gnome.Mutter.IdleMonitor", "/org/gnome/Mutter/IdleMonitor/Core",
                "org.gnome.Mutter.IdleMonitor", "GetIdletime", None, GLib.VariantType("(t)"),
                Gio.DBusCallFlags.NONE, 2000, None)
            return int(erg.unpack()[0])
        except GLib.Error:
            return None

    def _pruefen(self) -> bool:
        if not self.aktiv:
            return GLib.SOURCE_REMOVE
        leerlauf = self._system_leerlauf_ms()
        if leerlauf is not None and leerlauf >= self._leerlauf_ms:
            self._zeitgeber = 0
            self._ausloesen(tr("Leerlauf"))
            return GLib.SOURCE_REMOVE
        if time.monotonic() - self._letzte_aktivitaet >= self._app_leerlauf_s:
            self._zeitgeber = 0
            self._ausloesen(tr("App nicht benutzt"))
            return GLib.SOURCE_REMOVE
        return GLib.SOURCE_CONTINUE
