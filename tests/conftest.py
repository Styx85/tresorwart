import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Die Tests vergleichen die deutschen Quelltexte – unabhängig von der Sprache des Rechners.
from tresorwart import i18n  # noqa: E402

i18n.sprache_setzen(["de"])
