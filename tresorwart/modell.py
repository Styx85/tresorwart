"""Datenmodell: ein Tresor-Eintrag ohne Klartext-Passwort."""

from __future__ import annotations

import hashlib
import os
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from urllib.parse import parse_qs, urlsplit

from tresorwart import domains

# Stufen in aufsteigender Dringlichkeit
INFO, GELB, ROT = "info", "gelb", "rot"
GRUEN, GRAU = "gruen", "grau"
AMPEL_REIHENFOLGE = {ROT: 0, GELB: 1, GRUEN: 2, GRAU: 3}


@dataclass(frozen=True)
class Befund:
    art: str          # "leck", "schwach", "mehrfach", "alt", "http", "2fa", "passkey", "kein_passwort", "lokal_http"
    stufe: str        # ROT | GELB | INFO
    text: str
    link: str | None = None   # z. B. 2FA-Anleitung


@dataclass
class Eintrag:
    id: str
    name: str
    benutzer: str
    uris: list[str]
    hat_passwort: bool
    pw_sha1: str | None          # SHA-1 (hex, groß) – nur für HIBP und Mehrfach-Erkennung
    staerke: int | None          # 0–4 (zxcvbn-Skala)
    pw_geaendert: datetime | None
    hat_totp: bool
    hat_passkey: bool
    befunde: list[Befund] = field(default_factory=list)
    ampel: str = GRAU
    wichtigkeit: int = 1          # 1 normal, 2 wichtig, 3 sehr wichtig
    wichtigkeit_grund: str = ""
    geteilt: bool = False         # gehört einer Bitwarden-Organisation: nie Ziel von Ersetzen/Zusammenführen
    beiwerk: frozenset[str] = frozenset()   # Prüfwerte von Notiz, Einmalcode, Feldern … (siehe beiwerk())
    hat_notizen: bool = False     # nur ob – der Inhalt wird nicht gelesen/behalten (für die Dubletten-Prüfung)
    hat_felder: bool = False      # eigene Felder vorhanden
    hat_anhang: bool = False
    dubletten: list = field(default_factory=list)   # abgleich.Dublette, in denen der Eintrag steckt (von pruefung)
    pw_datum_belegt: bool = True  # False: nur das Anlagedatum – bei importierten Einträgen der Tag des Imports
    ordner: str = ""             # Ordner (Bitwarden) bzw. Gruppenpfad (KeePass), „/“ getrennt

    @cached_property
    def hosts(self) -> list[str]:
        out: list[str] = []
        for u in self.uris:
            h = domains.host_aus_uri(u)
            if h and h not in out:
                out.append(h)
        return out

    @cached_property
    def adressen(self) -> frozenset[str]:
        return frozenset(a for a in map(domains.adresse, self.uris) if a)

    @cached_property
    def domains(self) -> list[str]:
        out: list[str] = []
        for h in self.hosts:
            d = domains.registrierbare_domain(h)
            if d and d not in out:
                out.append(d)
        return out

    @cached_property
    def haupt_origin(self) -> str | None:
        """Erster öffentlicher Host (mit Port, falls nicht Standard), bevorzugt aus einer https-Adresse."""
        kandidaten = []
        for u in self.uris:
            h = domains.host_aus_uri(u)
            if h and not domains.ist_lokal(h):
                kandidaten.append((domains.schema_aus_uri(u) != "https", domains.origin_aus_uri(u)))
        if not kandidaten:
            return None
        return sorted(kandidaten, key=lambda k: k[0])[0][1]

    @cached_property
    def suchtext(self) -> str:
        return " ".join([self.name, self.benutzer, *self.hosts]).casefold()


def _datum(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)   # immer vergleichbar (UTC)


def _merkmal(art: str, *werte) -> str:
    return f"{art}:{sha1_hex(chr(0).join(str(w or '') for w in werte))}"


def totp_werte(totp: str) -> tuple[str, ...]:
    """(Geheimnis, Stellen, Takt, Verfahren, Art), gleich geschrieben für nacktes Geheimnis und otpauth://"""
    roh = totp.strip()
    geheim, angaben, art = roh, {}, "totp"
    if roh.lower().startswith("steam://"):
        geheim, art = roh[8:], "steam"
    elif "://" in roh:
        try:
            u = urlsplit(roh)
            angaben = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
            art = "steam" if angaben.get("encoder", "").lower() == "steam" else (u.hostname or "totp")
        except ValueError:                         # kaputte Adresse: unverändert vergleichen
            return (roh,)
        geheim = angaben.get("secret") or roh
    geheim = geheim.replace(" ", "").replace("-", "").rstrip("=").upper()
    if art == "steam":                             # Stellen und Takt sind dort fest
        return geheim, "steam"
    return (geheim, angaben.get("digits", "6"), angaben.get("period", "30"),
            angaben.get("algorithm", "SHA1").upper().replace("-", ""), art, angaben.get("counter", ""))


def merkmale(notizen=None, totp=None, felder=(), passkeys=(), anhaenge=(), hosts=()) -> frozenset[str]:
    """Prüfwerte von allem, was ein Zugang außer Benutzer und Passwort mitbringt. Im Nebenspeicher gelöscht
    wird nur, wenn der Haupttresor all das auch hat. felder: (Name, Wert), passkeys: Kennungen, anhaenge:
    (Name, Prüfwert oder Kennung); fehlt die Kennung, passt der Wert nie.
    EN: check values of everything a login carries besides user and password; it is only deleted in another
    store if the main vault has all of it too. A missing id never matches."""
    out = set()
    if text := "\n".join((notizen or "").splitlines()).strip():
        out.add(_merkmal("notiz", text))
    if (totp or "").strip():
        out.add(_merkmal("totp", *totp_werte(totp)))
    out |= {_merkmal("feld", n, w) for n, w in felder if w}
    out |= {_merkmal("passkey", p or os.urandom(16).hex()) for p in passkeys}
    out |= {_merkmal("anhang", n, k or os.urandom(16).hex()) for n, k in anhaenge}
    out |= {_merkmal("host", h.removeprefix("www.")) for h in hosts if h}
    return frozenset(out)


def beiwerk(item: dict, neben: bool = False) -> frozenset[str]:
    """merkmale() eines bw-Eintrags; KeePass bringt sie ohne Adressen fertig mit (_beiwerk). neben: Eintrag
    im Nebenspeicher, dessen erste Adresse schon der Abgleich prüft – hier zählen nur die weiteren."""
    login = item.get("login") or {}
    # mit Port, falls nicht üblich; Adressen ohne Host (Apps) ganz
    hosts = [domains.origin_aus_uri(u["uri"]) or u["uri"] for u in login.get("uris") or [] if u and u.get("uri")]
    if neben:
        hosts = [h for h in hosts[1:] if h and h.removeprefix("www.") != (hosts[0] or "").removeprefix("www.")]
    if "_beiwerk" in item:
        return item["_beiwerk"] | merkmale(hosts=hosts)
    return merkmale(item.get("notes"), login.get("totp"),
                    [(f.get("name"), f.get("value")) for f in item.get("fields") or []],
                    [c.get("credentialId") for c in login.get("fido2Credentials") or []],
                    # den Inhalt nennt die Liste nicht: ein Anhang gilt nie als anderswo vorhanden
                    [(a.get("fileName"), a.get("id")) for a in item.get("attachments") or []], hosts)


def sha1_hex(passwort: str) -> str:
    return hashlib.sha1(passwort.encode("utf-8")).hexdigest().upper()


def aus_bw_item(item: dict, staerke_fn) -> Eintrag | None:
    """Baut einen Eintrag aus einem `bw list items`-Objekt.

    Das Klartext-Passwort wird nur hier kurz angefasst (Hash + Stärke) und
    nicht im Eintrag gespeichert.
    """
    if item.get("type") != 1:  # nur Logins
        return None
    login = item.get("login") or {}
    uris = [u.get("uri") for u in (login.get("uris") or []) if u and u.get("uri")]
    pw = login.get("password") or ""
    benutzer = login.get("username") or ""
    name = item.get("name") or ""
    hat_pw = bool(pw)
    sha = sha1_hex(pw) if hat_pw else None
    if not hat_pw and login.get("_sha1"):          # Firefox: Prüfwert im Leseprozess berechnet
        hat_pw, sha = True, login["_sha1"]
        staerke = login.get("_staerke")
    elif hat_pw:
        hinweise = [benutzer, name] + [domains.host_aus_uri(u) or "" for u in uris]
        staerke = staerke_fn(pw, [h for h in hinweise if h])
    else:
        staerke = None
    pw = None  # noqa: F841 – Referenz sofort aufgeben
    return Eintrag(
        id=item.get("id") or "",
        ordner=str(item.get("_ordner") or ""),
        name=name,
        benutzer=benutzer,
        uris=uris,
        hat_passwort=hat_pw,
        pw_sha1=sha,
        staerke=staerke,
        pw_geaendert=_datum(login.get("passwordRevisionDate")) or _datum(item.get("creationDate"))
        or _datum(item.get("revisionDate")),
        pw_datum_belegt=_datum(login.get("passwordRevisionDate")) is not None and login.get("_datum_belegt", True),
        hat_totp=bool(login.get("totp")),
        hat_passkey=bool(login.get("fido2Credentials")),
        geteilt=bool(item.get("organizationId")),
        beiwerk=beiwerk(item),
        hat_notizen=bool(item.get("notes") or item.get("_hat_notizen")),
        hat_felder=bool(item.get("fields") or item.get("_hat_felder")),
        hat_anhang=bool(item.get("attachments") or item.get("_hat_anhang")),
    )


def fehlerort(exc: BaseException) -> str:
    """Fehlerart und Codestellen ohne Fehlertext und ohne Werte (der Text kann Tresordaten enthalten).
    EN: exception type and code locations, without message or values (the message may contain vault data)."""
    orte = [f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in traceback.extract_tb(exc.__traceback__)]
    return f"{type(exc).__name__} @ " + " ← ".join(reversed(orte[-4:]))


def aus_bw_liste(items: list[dict], staerke_fn, uebersprungen: list[str] | None = None) -> list[Eintrag]:
    """Wandelt die Liste um und leert sie danach (Klartext nicht länger als nötig halten).

    Mit `uebersprungen` (nur für die Anzeige): ein Eintrag, der sich nicht lesen lässt, wird
    ausgelassen und sein Fehlerort dort vermerkt. Ohne (Abgleich/Schreiben): Fehler bricht ab,
    damit nichts für „fehlt“ gehalten wird.
    EN: with `uebersprungen` (display only) an unreadable entry is skipped and its error location
    recorded; without it (sync/writing) the error aborts, so nothing is mistaken for missing."""
    out = []
    try:
        for it in items:
            try:
                e = aus_bw_item(it, staerke_fn)
            except Exception as exc:  # noqa: BLE001
                if uebersprungen is None:
                    raise
                uebersprungen.append(fehlerort(exc))
                continue
            if e is not None:
                out.append(e)
    finally:
        for it in items:
            if isinstance(it, dict) and isinstance(it.get("login"), dict):
                it["login"].pop("password", None)
                it["login"].pop("totp", None)
                it["login"].pop("passwordHistory", None)
            if isinstance(it, dict):
                it.pop("passwordHistory", None)
        items.clear()
    return out
