"""Have I Been Pwned – Pwned Passwords Range-API (k-Anonymität).

Gesendet werden nur die ersten 5 Zeichen des SHA-1-Hashes; mit
`Add-Padding: true` füllt der Server die Antwort mit Schein-Einträgen
(Zählwert 0) auf, damit auch die Antwortgröße nichts verrät.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable

API = "https://api.pwnedpasswords.com/range/"
KOPF = {"Add-Padding": "true", "User-Agent": "Tresorwart"}


_sitzung = None
_sitzung_sperre = threading.Lock()


def _abrufen_requests(praefix: str) -> str:
    """Eine gemeinsame HTTP-Sitzung (Keep-Alive): ~0,1 s statt ~0,5 s je Abfrage."""
    global _sitzung
    import requests
    from requests.adapters import HTTPAdapter

    with _sitzung_sperre:
        if _sitzung is None:
            s = requests.Session()
            s.trust_env = False   # keine .netrc/Proxy-Variablen
            s.mount("https://", HTTPAdapter(pool_connections=1, pool_maxsize=8))
            s.headers.update(KOPF)
            _sitzung = s
    antwort = _sitzung.get(API + praefix, timeout=15, allow_redirects=False)
    antwort.raise_for_status()
    if antwort.status_code != 200:
        raise OSError(f"HTTP {antwort.status_code}")
    return antwort.text


def zaehle_in_antwort(text: str, suffix: str) -> int:
    """Treffer-Anzahl für den 35-stelligen Suffix; Padding-Zeilen (0) zählen nicht."""
    suffix = suffix.upper()
    for zeile in text.splitlines():
        teil, _, anzahl = zeile.strip().partition(":")
        if teil.upper() == suffix:
            try:
                return max(int(anzahl), 0)
            except ValueError:
                return 0
    return 0


class HibpPruefer:
    def __init__(self, abrufen: Callable[[str], str] | None = None, parallel: int = 8):
        self._abrufen = abrufen or _abrufen_requests
        self._parallel = parallel
        self._cache: dict[str, str] = {}   # Präfix -> Antwort (nur im Speicher)

    def leeren(self) -> None:
        self._cache.clear()

    def _antwort(self, praefix: str) -> str | None:
        if praefix in self._cache:
            return self._cache[praefix]
        try:
            text = self._abrufen(praefix)
        except Exception:
            return None
        self._cache[praefix] = text
        return text

    def pruefe(self, hashes: Iterable[str]) -> dict[str, int | None]:
        """SHA-1-Hex -> Anzahl Lecks (None = Abfrage fehlgeschlagen)."""
        hashes = {h.upper() for h in hashes if h and len(h) == 40}
        praefixe = sorted({h[:5] for h in hashes})
        with ThreadPoolExecutor(max_workers=self._parallel) as pool:
            antworten = dict(zip(praefixe, pool.map(self._antwort, praefixe)))
        ergebnis: dict[str, int | None] = {}
        for h in hashes:
            text = antworten.get(h[:5])
            ergebnis[h] = None if text is None else zaehle_in_antwort(text, h[5:])
        return ergebnis
