"""Hosts und registrierbare Domains aus Tresor-Adressen.

Bewusst ohne Public-Suffix-Liste (keine weitere Abhängigkeit, kein Netz):
eine kleine Liste üblicher Zweit-Ebenen-Endungen reicht für die Zuordnung
zu 2FA-Verzeichnis und Wichtigkeit.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

# Endungen, unter denen die registrierbare Domain drei Labels hat.
_ZWEITE_EBENE = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
    "com.br", "com.cn", "com.tr", "co.in", "co.za", "com.mx", "com.ar",
    "co.at", "or.at", "gv.at", "ac.at", "com.pl", "co.il", "com.sg",
    "com.hk", "co.kr", "com.tw", "com.es", "com.pt", "com.ua",
}

_LOKALE_ENDUNGEN = (".local", ".lan", ".home", ".internal", ".fritz.box", ".localhost", ".home.arpa")


def host_aus_uri(uri: str | None) -> str | None:
    """Host (klein, ohne Port) aus einer Tresor-Adresse; None wenn keine Web-Adresse."""
    if not uri:
        return None
    uri = uri.strip()
    if "://" not in uri:
        # Bitwarden erlaubt Adressen ohne Schema ("example.com/login").
        if ":" in uri.split("/", 1)[0] and not uri.split("/", 1)[0].rsplit(":", 1)[-1].isdigit():
            return None  # z. B. "androidapp:..." ohne Schrägstriche
        uri = "https://" + uri
    try:
        teile = urlsplit(uri)
    except ValueError:
        return None
    if teile.scheme not in ("http", "https"):
        return None
    try:
        host = teile.hostname
    except ValueError:
        return None
    if not host:
        return None
    return host.rstrip(".").lower()


def schema_aus_uri(uri: str | None) -> str | None:
    if not uri:
        return None
    uri = uri.strip()
    if "://" not in uri:
        return None
    return uri.split("://", 1)[0].lower()


def ist_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def ist_lokal(host: str) -> bool:
    """Heimnetz-/Gerätadresse (Router, NAS …) statt öffentlicher Webseite."""
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(_LOKALE_ENDUNGEN) or "." not in h:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def registrierbare_domain(host: str | None) -> str | None:
    """'login.paypal.com' -> 'paypal.com', 'www.bbc.co.uk' -> 'bbc.co.uk'."""
    if not host or ist_ip(host):
        return None
    labels = [l for l in host.lower().strip(".").split(".") if l]
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in _ZWEITE_EBENE:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def origin_aus_uri(uri: str | None) -> str | None:
    """'host' oder 'host:port' für eine https-Adresse daraus; IPv6 in eckigen Klammern."""
    host = host_aus_uri(uri)
    if not host:
        return None
    u = uri.strip()
    if "://" not in u:
        u = "https://" + u
    try:
        port = urlsplit(u).port
    except ValueError:
        port = None
    h = f"[{host}]" if ":" in host else host
    return f"{h}:{port}" if port and port not in (80, 443) else h
