"""Ordner-Vorschläge: Regeln (Ordner ← Erkennungsmerkmale), Grundauswahl und Zuordnung.

Ein Merkmal ist
- eine Domain („sparkasse.de“): passt auf die Domain und alle Unteradressen,
- ein Adressbereich („192.168.10.0/24“) oder eine IP,
- „@lokal“: jede Heimnetz-Adresse (private IP, .local, .fritz.box …),
- sonst ein Wort, das in Adresse oder Name vorkommt („bank“).
Genauere Treffer gewinnen: Domain/Adressbereich vor Wort vor „@lokal“. So schlägt ein Standort
(„Heimnetz & Geräte/Zuhause“ mit Adressbereich) die allgemeine Heimnetz-Regel.
Alles lokal, ohne Netz.

EN: folder suggestions: rules (folder ← match patterns), defaults and assignment. A pattern is a
domain, an address range/IP, "@lokal" (any home-network address) or a word in address or name.
More specific matches win: domain/range before word before "@lokal". Offline only.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from tresorwart import domains
from tresorwart.i18n import tr

LOKAL = "@lokal"
_FUELLWOERTER = {"from", "aus", "von", "de", "du", "the", "data", "daten", "passwords", "passwörter", "logins"}
UNBEKANNT = "?"          # Ordner-ID ohne bekannten Namen: gilt als „hat einen Ordner“ (nie anfassen)

# Ordnernamen, die nach einem Import aussehen: zählen als „ohne Ordner“
# EN: folder names that look like an import: count as "no folder"
_IMPORT_WOERTER = {"import", "imported", "importiert", "firefox", "chrome", "chromium", "edge", "safari", "brave",
                   "opera", "lastpass", "1password", "dashlane", "keepass", "keepassxc", "bitwarden", "csv"}


@dataclass
class Regel:
    ordner: str
    muster: list[str] = field(default_factory=list)


def grundauswahl() -> list[Regel]:
    """Vorgaben – werden zur eigenen Liste, sobald man sie in den Einstellungen ändert."""
    return [
        Regel(tr("Banken & Finanzen"), [
            "paypal.com", "paypal.de", "klarna.com", "sparkasse.de", "volksbank.de", "vr.de", "commerzbank.de",
            "deutsche-bank.de", "postbank.de", "ing.de", "dkb.de", "comdirect.de", "consorsbank.de",
            "n26.com", "c24.de", "targobank.de", "hypovereinsbank.de", "santander.de", "traderepublic.com",
            "scalable.capital", "flatex.de", "onvista.de", "smartbroker.de", "revolut.com", "wise.com",
            "amex.de", "americanexpress.com", "barclays.de", "advanzia.com", "lbb.de", "psd-bank.de",
            "sparda.de", "gls.de", "bank", "sparkasse", "volksbank", "raiffeisen", "finanz"]),
        Regel(tr("Einkaufen"), [
            "amazon.de", "amazon.com", "ebay.de", "ebay.com", "otto.de", "zalando.de", "idealo.de",
            "mediamarkt.de", "saturn.de", "lidl.de", "aldi.de", "ikea.com", "ikea.de", "rewe.de", "dm.de",
            "rossmann.de", "douglas.de", "tchibo.de", "obi.de", "hornbach.de", "bauhaus.info", "conrad.de",
            "reichelt.de", "alternate.de", "mindfactory.de", "cyberport.de", "notebooksbilliger.de",
            "kleinanzeigen.de", "etsy.com", "aliexpress.com", "temu.com", "shein.com", "zooplus.de",
            "thalia.de", "hugendubel.de", "galaxus.de", "shop"]),
        Regel(tr("E-Mail & Kommunikation"), [
            "google.com", "gmail.com", "gmx.de", "gmx.net", "web.de", "t-online.de", "posteo.de",
            "mailbox.org", "outlook.com", "live.com", "hotmail.com", "yahoo.com", "proton.me",
            "protonmail.com", "icloud.com", "apple.com", "1und1.de", "ionos.de", "freenet.de",
            "whatsapp.com", "signal.org", "telegram.org", "threema.ch", "zoom.us", "skype.com",
            "teams.microsoft.com", "mail"]),
        Regel(tr("Soziale Netze & Foren"), [
            "facebook.com", "instagram.com", "x.com", "twitter.com", "reddit.com", "linkedin.com",
            "xing.com", "tiktok.com", "pinterest.com", "mastodon.social", "bsky.app", "discord.com",
            "tumblr.com", "snapchat.com", "forum", "community"]),
        Regel(tr("Behörden & Versicherung"), [
            "elster.de", "bund.de", "arbeitsagentur.de", "deutsche-rentenversicherung.de", "bzst.de",
            "tk.de", "aok.de", "barmer.de", "dak.de", "ikk-classic.de", "huk.de", "huk24.de", "allianz.de",
            "ergo.de", "axa.de", "devk.de", "check24.de", "verivox.de", "stadtwerke", "versicherung",
            "krankenkasse", "finanzamt", "behoerde", "rundfunkbeitrag.de"]),
        Regel(tr("Mobilität & Reisen"), [
            "bahn.de", "db.de", "lufthansa.com", "eurowings.com", "ryanair.com", "easyjet.com",
            "condor.com", "booking.com", "airbnb.com", "airbnb.de", "expedia.de", "hrs.de", "trivago.de",
            "flixbus.de", "uber.com", "bolt.eu", "share-now.com", "miles-mobility.com", "sixt.de",
            "europcar.de", "adac.de", "tankstelle", "hotel"]),
        Regel(tr("Streaming & Medien"), [
            "netflix.com", "spotify.com", "disneyplus.com", "primevideo.com", "audible.de", "audible.com",
            "youtube.com", "twitch.tv", "joyn.de", "rtlplus.de", "waipu.tv", "zattoo.com", "dazn.com",
            "sky.de", "wowtv.de", "deezer.com", "tidal.com", "apple.tv", "paramountplus.com", "kindle",
            "spiegel.de", "zeit.de", "faz.net", "sueddeutsche.de"]),
        Regel(tr("Heimnetz & Geräte"), [LOKAL, "myfritz.net", "fritz.box", "duckdns.org", "dyndns",
                                          "home-assistant.io", "nabu.casa", "router"]),
        Regel(tr("Arbeit & Entwicklung"), [
            "github.com", "gitlab.com", "bitbucket.org", "atlassian.net", "atlassian.com", "slack.com",
            "notion.so", "aws.amazon.com", "azure.com", "portal.azure.com", "cloud.google.com",
            "digitalocean.com", "hetzner.com", "hetzner.de", "netcup.de", "strato.de", "cloudflare.com",
            "docker.com", "npmjs.com", "pypi.org", "jetbrains.com", "openai.com", "anthropic.com",
            "jira", "confluence"]),
        Regel(tr("Gesundheit"), [
            "doctolib.de", "jameda.de", "shop-apotheke.com", "docmorris.de", "medikamente-per-klick.de",
            "garmin.com", "fitbit.com", "strava.com", "withings.com", "arzt", "apotheke", "praxis", "klinik"]),
        Regel(tr("Spiele"), [
            "steampowered.com", "steamcommunity.com", "epicgames.com", "nintendo.com", "nintendo.de",
            "playstation.com", "xbox.com", "ea.com", "ubisoft.com", "gog.com", "battle.net",
            "blizzard.com", "riotgames.com", "minecraft.net", "roblox.com"]),
    ]


def regeln_aus(daten) -> list[Regel]:
    """Aus den Einstellungen (Liste von {ordner, muster}); nichts gespeichert = Grundauswahl.
    Hat man alle Regeln gelöscht, wird ein Platzhalter gespeichert – dann gibt es keine Regeln."""
    out = []
    for d in daten or []:
        if isinstance(d, dict) and str(d.get("ordner") or "").strip():
            muster = [str(m).strip() for m in d.get("muster") or [] if str(m).strip()]
            out.append(Regel(str(d["ordner"]).strip(), muster))
    return out if daten else grundauswahl()


def ist_import_ordner(name: str) -> bool:
    """Nur ganze Wörter des obersten Ordners („Firefox Import“, „Imported from Chrome“), nicht „Knowledge“.
    EN: whole words of the top-level folder only."""
    if not name or name == UNBEKANNT:
        return False
    teile = [t for t in re.split(r"[^a-z0-9äöüß]+", name.split("/", 1)[0].lower()) if t]
    # nur wenn der Name ausschließlich aus Import-Wörtern, Füllwörtern und Zahlen besteht („Safari-Reisen“ nicht)
    # EN: only if the name consists solely of import words, filler words and numbers
    return any(t in _IMPORT_WOERTER for t in teile) and all(
        t in _IMPORT_WOERTER or t in _FUELLWOERTER or t.isdigit() for t in teile)


def ohne_ordner(e) -> bool:
    """Eintrag hat keinen Ordner – oder nur einen Import-Ordner."""
    return not e.ordner or ist_import_ordner(e.ordner)


def _ist_netz(m: str):
    try:
        return ipaddress.ip_network(m, strict=False)
    except ValueError:
        return None


def _privat(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_private
    except ValueError:
        return False


def _lokal(hosts: list[str]) -> bool:
    return any(domains.ist_lokal(h) or _privat(h) for h in hosts)


class _Abgleich:
    """Regeln einmal aufbereitet, damit auch Tausende Einträge schnell gehen. Rang eines Treffers:
    (Art, Genauigkeit) – Art 3 = Domain/Adressbereich, 2 = Wort, 1 = @lokal. Genauigkeit: bei Netzen die
    Präfixlänge (einzelne IP schlägt Bereich), bei Domains die Länge. Bei Gleichstand gewinnt die erste Regel.
    Wörter zählen bei Heimnetz-Adressen nicht („MQTT Broker“ ist keine Bank).
    EN: rules prepared once so thousands of entries stay fast; rank = (kind, precision), first rule wins ties;
    words are ignored for home-network addresses."""

    def __init__(self, regeln: list[Regel]):
        self.domains: dict[str, tuple[int, str]] = {}      # Domain → (Reihenfolge, Ordner)
        self.netze, self.anfaenge, self.woerter = [], [], []
        self.lokal: tuple[int, str] | None = None
        nr = 0
        for r in regeln:
            for m in r.muster:
                nr += 1
                ziel = (nr, r.ordner)
                ml = m.lower().strip()
                if ml == LOKAL:
                    self.lokal = self.lokal or ziel
                elif re.fullmatch(r"[0-9.]+\.", ml):       # „192.168.10.“ = Anfang einer Adresse
                    self.anfaenge.append((ml, ziel))
                elif re.fullmatch(r"[0-9a-f.:/\[\]]+", ml) and any(c.isdigit() for c in ml) and (
                        netz := _ist_netz(ml)) is not None:
                    self.netze.append((netz, ziel))
                elif "." in ml:
                    self.domains.setdefault(ml, ziel)
                elif len(ml) >= 3:
                    self.woerter.append((ml, ziel))

    def ordner(self, e) -> str | None:
        hosts = [h.lower() for h in e.hosts]
        treffer: list[tuple[int, int, int, str]] = []      # (Art, Genauigkeit, -Reihenfolge, Ordner)

        def dazu(art, genau, ziel):
            treffer.append((art, genau, -ziel[0], ziel[1]))
        for h in hosts:
            teile = h.split(".")
            for i in range(len(teile)):
                d = ".".join(teile[i:])
                if d in self.domains:
                    dazu(3, len(d), self.domains[d])
                    break                                  # die längste zuerst – EN: longest first
            for anfang, ziel in self.anfaenge:
                if h.startswith(anfang):
                    dazu(3, anfang.count(".") * 8, ziel)
            if self.netze:
                try:
                    ip = ipaddress.ip_address(h.strip("[]"))
                except ValueError:
                    continue
                for netz, ziel in self.netze:
                    if ip in netz:
                        dazu(3, netz.prefixlen, ziel)
        if not treffer:
            if _lokal(hosts):
                if self.lokal:
                    dazu(1, 0, self.lokal)
            else:
                name = (e.name or "").lower()
                for wort, ziel in self.woerter:
                    if wort in name or any(wort in h for h in hosts):
                        dazu(2, 0, ziel)
                        break
        return max(treffer)[3] if treffer else None


def vorschlag(e, regeln: list[Regel]) -> str | None:
    """Bester Ordner für einen Eintrag oder None (unsicher)."""
    return _Abgleich(regeln).ordner(e)


def vorschlaege(eintraege, regeln: list[Regel]) -> dict[str, str]:
    """Eintrags-ID → vorgeschlagener Ordner, nur für Einträge ohne (echten) Ordner, nie für geteilte."""
    out = {}
    abgleich = _Abgleich(regeln)
    for e in eintraege:
        if getattr(e, "geteilt", False) or not ohne_ordner(e):
            continue
        v = abgleich.ordner(e)
        if v and v != e.ordner:
            out[e.id] = v
    return out


def ziele(eintraege, regeln: list[Regel]) -> list[str]:
    """Wählbare Ordner: aus den Regeln und die vorhandenen (ohne Import-Ordner und unbekannte).
    EN: selectable folders: from the rules plus existing ones (no import or unknown folders)."""
    return list(dict.fromkeys([r.ordner for r in regeln] + sorted(
        {e.ordner for e in eintraege if e.ordner and e.ordner != UNBEKANNT and not ist_import_ordner(e.ordner)})))


def ergebnis_wahl(vorhanden: list[tuple[str, str, str]], eintraege, regeln: list[Regel],
                  pfade: list[str]) -> tuple[list[tuple[str, str, str]], int, bool]:
    """Ordner-Auswahl beim Zusammenführen. vorhanden: je Eintrag (ID, Ordner, Name), eintraege in
    derselben Reihenfolge. Ergebnis: Optionen (Anzeige, "eintrag" | "pfad", ID bzw. Pfad), Vorauswahl
    und ob sie ein Vorschlag aus den Regeln ist. Ein echter Ordner geht vor, dann der Vorschlag,
    dann der Import-Ordner.
    EN: folder choice when merging; a real folder wins, then the suggestion, then an import folder."""
    optionen, gesehen = [], set()
    for i, roh, name in vorhanden:
        if roh and roh not in gesehen:
            gesehen.add(roh)
            optionen.append((name or "…", "eintrag", i))
    echt = next((k for k, (n, _a, _i) in enumerate(optionen) if not ist_import_ordner(n)), None)
    ab = _Abgleich(regeln)
    vor = None if echt is not None else next((v for e in eintraege if (v := ab.ordner(e))), None)
    namen = {n.casefold() for n, _a, _i in optionen}
    optionen += [(p, "pfad", p) for p in ([vor] if vor else []) + [p for p in pfade if p != vor]
                 if p.casefold() not in namen]
    optionen.append(("", "pfad", ""))                       # ohne Ordner
    if echt is not None:
        return optionen, echt, False
    if vor:
        return optionen, next(k for k, (n, _a, _i) in enumerate(optionen) if n.casefold() == vor.casefold()), True
    return optionen, 0 if gesehen else len(optionen) - 1, False       # bleibt, wo er ist – EN: stays put
