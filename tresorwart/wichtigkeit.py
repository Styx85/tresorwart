"""Wie wichtig ist ein Konto? 3 = Schlüsselkonto (Mail, Bank, Identität), 2 = wichtig, 1 = normal."""

from __future__ import annotations

from tresorwart.i18n import tr

# Stichworte aus dem 2FA Directory (Feld "keywords")
# Übersetzer: Kontoart als Grund für „sehr wichtig“ („Bank“ = Geldinstitut)
_STICHWORT_3 = {"banking": tr("Bank"), "email": tr("E-Mail"), "payments": tr("Zahlungen"), "identity": tr("Identität"),
                "finance": tr("Finanzen"), "investing": tr("Geldanlage"), "cryptocurrencies": tr("Krypto"),
                "government": tr("Behörde"), "security": tr("Sicherheit"), "backup": tr("Datensicherung")}
_STICHWORT_2 = {"cloud": tr("Cloud"), "retail": tr("Einkauf"), "social": tr("Soziales Netz"),
                "communication": tr("Kommunikation"), "developer": tr("Entwicklung"), "domains": tr("Domains"),
                "hosting": tr("Hosting"), "health": tr("Gesundheit"), "insurance": tr("Versicherung"),
                "utilities": tr("Versorger"), "transport": tr("Verkehr"), "remote": tr("Fernzugriff")}

_DOMAINS_3 = {
    # Mail / Identität
    "google.com": tr("Google-Konto"), "gmail.com": tr("E-Mail"), "apple.com": tr("Apple-ID"), "icloud.com": tr("Apple-ID"),
    "microsoft.com": tr("Microsoft-Konto"), "live.com": tr("Microsoft-Konto"), "outlook.com": tr("E-Mail"),
    "gmx.de": tr("E-Mail"), "gmx.net": tr("E-Mail"), "web.de": tr("E-Mail"), "posteo.de": tr("E-Mail"),
    "mailbox.org": tr("E-Mail"), "proton.me": tr("E-Mail"), "protonmail.com": tr("E-Mail"), "t-online.de": tr("E-Mail"),
    "freenet.de": tr("E-Mail"), "yahoo.com": tr("E-Mail"),
    # Geld
    "paypal.com": tr("Zahlungen"), "paypal.de": tr("Zahlungen"), "sparkasse.de": tr("Bank"), "dkb.de": tr("Bank"),
    "ing.de": tr("Bank"), "comdirect.de": tr("Bank"), "consorsbank.de": tr("Bank"), "n26.com": tr("Bank"),
    "commerzbank.de": tr("Bank"), "deutsche-bank.de": tr("Bank"), "postbank.de": tr("Bank"), "targobank.de": tr("Bank"),
    "vr.de": tr("Bank"), "volksbank.de": tr("Bank"), "traderepublic.com": tr("Geldanlage"), "scalable.capital": tr("Geldanlage"),
    "amazon.de": tr("Einkauf mit Zahlungsdaten"), "amazon.com": tr("Einkauf mit Zahlungsdaten"),
    # Behörden / Kern
    "elster.de": tr("Behörde"), "bund.de": tr("Behörde"), "github.com": tr("Code und Zugänge"),
}


def bewerte(domains: list[str], stichworte: list[str], extra_wichtig: dict[str, str] | None = None) -> tuple[int, str]:
    extra_wichtig = extra_wichtig or {}
    for d in domains:
        if d in extra_wichtig:
            return 3, extra_wichtig[d]
        if d in _DOMAINS_3:
            return 3, _DOMAINS_3[d]
    for s in stichworte:
        if s in _STICHWORT_3:
            return 3, _STICHWORT_3[s]
    for s in stichworte:
        if s in _STICHWORT_2:
            return 2, _STICHWORT_2[s]
    return 1, ""
