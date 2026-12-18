"""Build-Hook für hatchling: legt Übersetzungen und den Starter ins Wheel.

- po/<sprache>.po (Sprachen aus po/LINGUAS) → tresorwart/locale/<sprache>/LC_MESSAGES/tresorwart.mo,
  übersetzt mit Babel (reines Python, gepinnt) statt msgfmt – so hängt das Paket nicht von der
  gettext-Version der Bau-Maschine ab.
- data/io.github.Styx85.Tresorwart.desktop.in → share/applications/…desktop mit Exec=tresorwart.

EN: hatchling build hook: compiles translations with Babel (pure Python, pinned, so the result
does not depend on the build machine's gettext) and adds the .desktop file to the wheel.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

APP_ID = "io.github.Styx85.Tresorwart"


class TresorwartHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict) -> None:
        if self.target_name != "wheel":
            return
        from babel.messages.mofile import write_mo
        from babel.messages.pofile import read_po

        wurzel = Path(self.root)
        self._tmp = Path(tempfile.mkdtemp(prefix="tresorwart-build-"))
        for sprache in (wurzel / "po" / "LINGUAS").read_text(encoding="utf-8").split():
            with open(wurzel / "po" / f"{sprache}.po", "rb") as f:
                katalog = read_po(f, locale=sprache, domain="tresorwart")
            mo = self._tmp / f"{sprache}.mo"
            with open(mo, "wb") as f:
                write_mo(f, katalog, use_fuzzy=False)
            build_data["force_include"][str(mo)] = f"tresorwart/locale/{sprache}/LC_MESSAGES/tresorwart.mo"

        vorlage = (wurzel / "data" / f"{APP_ID}.desktop.in").read_text(encoding="utf-8")
        desktop = self._tmp / f"{APP_ID}.desktop"
        desktop.write_text(vorlage.replace("@BIN@", "tresorwart"), encoding="utf-8")
        build_data["shared_data"][str(desktop)] = f"share/applications/{APP_ID}.desktop"

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        tmp = getattr(self, "_tmp", None)
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
