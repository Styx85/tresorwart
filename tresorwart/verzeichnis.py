"""2FA- und Passkey-Verzeichnisse (öffentliche Listen, wöchentlich zwischengespeichert).

Quellen:
- 2FA Directory (https://2fa.directory/) von 2factorauth, MIT-Lizenz:
  https://api.2fa.directory/v3/all.json
- Passkeys-Verzeichnis von 2factorauth (passkeys.2fa.directory):
  https://passkeys-api.2fa.directory/v1/all.json
Die Dateien enthalten nur öffentliche Angaben zu Webseiten, nichts aus dem Tresor.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from tresorwart.i18n import tr

URL_2FA = "https://api.2fa.directory/v3/all.json"
URL_PASSKEYS = "https://passkeys-api.2fa.directory/v1/all.json"
MAX_ALTER = 7 * 24 * 3600
QUELLENHINWEIS = tr("2FA-Daten aus dem 2FA Directory ({adresse_verzeichnis}) von 2factorauth ({adresse_projekt}).").format(
    adresse_verzeichnis="https://2fa.directory/", adresse_projekt="https://github.com/2factorauth/")

# Übersetzer: 2FA-Verfahren
METHODEN_TEXT = {
    "totp": tr("Authenticator-App"),
    "u2f": tr("Sicherheitsschlüssel"),
    "sms": tr("SMS"),
    "call": tr("Anruf"),
    "email": tr("E-Mail-Code"),
    "custom-software": tr("eigene App"),
    "custom-hardware": tr("eigenes Gerät"),
}


@dataclass
class ZweiFA:
    methoden: list[str]
    anleitung: str | None
    stichworte: list[str] = field(default_factory=list)


@dataclass
class Passkey:
    ohne_passwort: bool
    als_zweiter_faktor: bool
    anleitung: str | None


def _https_oder_none(url) -> str | None:
    return url if isinstance(url, str) and url.startswith("https://") else None


def parse_2fa_v3(daten) -> dict[str, ZweiFA]:
    out: dict[str, ZweiFA] = {}
    if not isinstance(daten, list):
        return out
    for paar in daten:
        if not (isinstance(paar, list) and len(paar) == 2 and isinstance(paar[1], dict)):
            continue
        obj = paar[1]
        tfa = [m for m in (obj.get("tfa") or []) if isinstance(m, str)]
        eintrag = ZweiFA(
            methoden=tfa,
            anleitung=_https_oder_none(obj.get("documentation")),
            stichworte=[k for k in (obj.get("keywords") or []) if isinstance(k, str)],
        )
        for d in [obj.get("domain")] + list(obj.get("additional-domains") or []):
            if isinstance(d, str) and d:
                d = d.lower()
                # bei Doppelungen den Eintrag mit 2FA bevorzugen
                if d not in out or (not out[d].methoden and eintrag.methoden):
                    out[d] = eintrag
    return out


def parse_passkeys(daten) -> dict[str, Passkey]:
    out: dict[str, Passkey] = {}
    if not isinstance(daten, dict):
        return out
    for domain, obj in daten.items():
        if not (isinstance(domain, str) and isinstance(obj, dict)):
            continue
        out[domain.lower()] = Passkey(
            ohne_passwort=obj.get("passwordless") == "allowed",
            als_zweiter_faktor=obj.get("mfa") == "allowed",
            anleitung=_https_oder_none(obj.get("documentation")),
        )
    return out


def _abrufen_requests(url: str) -> bytes:
    import requests

    with requests.Session() as s:
        s.trust_env = False   # keine .netrc/Proxy-Variablen
        r = s.get(url, headers={"User-Agent": "Tresorwart"}, timeout=30, allow_redirects=False)
    r.raise_for_status()
    if r.status_code != 200:
        raise OSError(f"HTTP {r.status_code}")
    return r.content


def _cache_laden(pfad: Path, abrufen: Callable[[str], bytes], url: str, jetzt: float, form: type):
    """Liest aus dem Cache; älter als eine Woche (oder Zeit in der Zukunft) -> neu holen.

    Bei Netzfehler oder unerwarteter Struktur gilt der alte Stand.
    """
    alt = None
    if pfad.exists():
        try:
            alt = json.loads(pfad.read_bytes())
            if not isinstance(alt, form):
                alt = None
            elif 0 <= jetzt - pfad.stat().st_mtime < MAX_ALTER:
                return alt
        except (OSError, ValueError):
            alt = None
    try:
        roh = abrufen(url)
        daten = json.loads(roh)
    except Exception:
        return alt
    if not isinstance(daten, form) or not daten:
        return alt
    try:
        pfad.parent.mkdir(parents=True, exist_ok=True)
        tmp = pfad.with_suffix(".tmp")
        tmp.write_bytes(roh)
        os.replace(tmp, pfad)
    except OSError:
        pass
    return daten


# Domains, die das Verzeichnis unter einem anderen Namen führt
ALIASE = {"google.com": "mail.google.com", "youtube.com": "google.com",
          "icloud.com": "apple.com", "outlook.com": "microsoft.com", "live.com": "microsoft.com",
          "hotmail.com": "microsoft.com", "paypal.de": "paypal.com"}


def _kandidaten(domains, hosts) -> list[str]:
    out = list(hosts) + list(domains)
    for _ in range(2):  # Aliase dürfen auf Aliase zeigen (youtube -> google -> mail.google)
        out += [ALIASE[d] for d in out if d in ALIASE and ALIASE[d] not in out]
    return out


class Verzeichnis:
    def __init__(self, zweifa: dict[str, ZweiFA] | None = None, passkeys: dict[str, Passkey] | None = None):
        self.zweifa = zweifa or {}
        self.passkeys = passkeys or {}
        self.geladen = bool(zweifa or passkeys)

    @classmethod
    def laden(cls, cache_dir: Path, abrufen: Callable[[str], bytes] | None = None,
              jetzt: float | None = None) -> "Verzeichnis":
        abrufen = abrufen or _abrufen_requests
        jetzt = time.time() if jetzt is None else jetzt
        z = _cache_laden(cache_dir / "2fa-v3-all.json", abrufen, URL_2FA, jetzt, list)
        p = _cache_laden(cache_dir / "passkeys-v1-all.json", abrufen, URL_PASSKEYS, jetzt, dict)
        return cls(parse_2fa_v3(z), parse_passkeys(p))

    def zweifa_fuer(self, domains: list[str], hosts: list[str] = ()) -> ZweiFA | None:
        for d in _kandidaten(domains, hosts):
            if d in self.zweifa:
                return self.zweifa[d]
        return None

    def passkey_fuer(self, domains: list[str], hosts: list[str] = ()) -> Passkey | None:
        for d in _kandidaten(domains, hosts):
            if d in self.passkeys:
                return self.passkeys[d]
        return None
