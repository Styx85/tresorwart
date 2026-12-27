"""KeePass-Dateien (.kdbx, z. B. von KeePassXC) als zweite Kontoart – nur lesend.

Gleiche Schnittstelle wie BwClient (status/entsperren/synchronisieren/eintraege/sperren),
liefert Einträge im Format von `bw list items`, damit Prüfung und Oberfläche gleich bleiben.
Entsperrt = geöffnete Datenbank im Speicher; Sperren gibt sie frei. Das Hauptpasswort wird
nach dem Öffnen verworfen; zum Neu-Einlesen dient nur der abgeleitete Schlüssel (wie der
Sitzungsschlüssel bei bw). Die Datei wird nie geschrieben.
"""

from __future__ import annotations

import base64
import hashlib
import os
import threading
import uuid
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode

from tresorwart.bwclient import BwFehler, FalschesPasswort
from tresorwart.i18n import tr
from tresorwart.modell import merkmale, totp_werte


class KeePassFehlt(BwFehler):
    """python-pykeepass ist nicht installiert."""


INSTALLIEREN = tr("Für KeePass-Dateien fehlt python-pykeepass:  sudo pacman -S python-pykeepass")


def verfuegbar() -> bool:
    try:
        import pykeepass  # noqa: F401
    except ImportError:
        return False
    return True


def _iso(dt) -> str | None:
    return dt.isoformat() if dt else None


def _url(u: str) -> str:
    u = (u or "").strip()
    if u and "://" not in u and "." in u and " " not in u:
        return "https://" + u          # KeePass-URLs stehen oft ohne Schema drin
    return u


def _im_papierkorb(eintrag, papierkorb) -> bool:
    if papierkorb is None:
        return False
    g = eintrag.group
    while g is not None:
        if g.uuid == papierkorb.uuid:
            return True
        g = g.parentgroup
    return False


def _pw_geaendert(e):
    """Zeitpunkt der letzten Passwortänderung aus dem Verlauf des Eintrags.

    Ist das Passwort in allen gespeicherten Versionen gleich, gilt bei vorhandenem Verlauf
    die älteste Version (KeePassXC kürzt den Verlauf, ctime wäre zu alt), sonst ctime."""
    verlauf = [(h.mtime, h.password) for h in (e.history or []) if h.mtime]
    versionen = sorted(verlauf, key=lambda v: v[0])
    versionen.append((e.mtime, e.password))
    seit = None
    for zeit, pw in reversed(versionen):
        if pw != e.password:
            break
        seit = zeit
    if seit == versionen[0][0] and not verlauf:
        return e.ctime or seit        # nie geändert, kein Verlauf: seit Anlage
    return seit


_ADRESS_FELDER = ("KP2A_URL", "URL_")
# Einmalcode nach KeePass 2 (…-Secret in vier Schreibweisen) und älteren Plugins (TOTP Seed), dazu die Einstellungen
_OTP_GEHEIM = ("TOTP Seed", "TimeOtp-Secret-Base32", "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base64")
_OTP_EINSTELLUNGEN = ("TOTP Settings", "TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm")


def _base32(feld: str, wert: str) -> str | None:
    """Geheimnis aus dem Feld als Base32, None = nicht lesbar."""
    try:
        if feld == "TimeOtp-Secret-Hex":
            roh = bytes.fromhex(wert)
        elif feld == "TimeOtp-Secret-Base64":
            roh = base64.b64decode(wert, validate=True)
        elif feld == "TimeOtp-Secret":
            roh = wert.encode("utf-8")
        else:
            return wert.strip() or None
    except ValueError:
        return None
    return base64.b32encode(roh).decode().rstrip("=") or None


def _otp_feld(wert: str) -> str:
    """Feld „otp“: otpauth-Adresse, oder „key=…&step=…&size=…“ aus alten KeePassXC-Versionen."""
    if "://" not in wert and "key=" in wert:
        teile = {k.lower(): v[0] for k, v in parse_qs(wert).items()}
        verfahren = teile.get("otphashmode") or teile.get("otphashalgorithm")
        # Unbekanntes (z. B. Zähler) lieber unverändert lassen als einen falschen Code daraus machen
        if teile.pop("type", "totp").lower() == "totp" and teile.get("key") and set(teile) <= {"key", "size", "step", "otphashmode", "otphashalgorithm"}:
            return _otpauth(teile["key"], teile.get("size"), teile.get("step"), verfahren)
    return wert


def _otpauth(geheim: str, stellen=None, takt=None, verfahren=None) -> str:
    return "otpauth://totp/x?" + urlencode({
        "secret": geheim, "digits": stellen or "6", "period": takt or "30",
        "algorithm": (verfahren or "SHA1").upper().replace("HMAC-", "").replace("-", "")})


def einmalcode(otp: str | None, eigene: dict) -> tuple[str | None, frozenset[str]]:
    """(Einmalcode samt Einstellungen, eigene Felder, in denen er steckt). Nur diese Felder sind mit ihm erledigt;
    ein zweites, anderes Geheimnis oder ein Zähler-Code (HmacOtp) bleibt ein gewöhnliches Feld.
    EN: (code with its settings, custom fields it came from); any other secret stays an ordinary field."""
    gefunden = {k: g for k in _OTP_GEHEIM if eigene.get(k) and (g := _base32(k, eigene[k]))}
    otp = otp or eigene.get("otp")
    if otp:
        code = _otp_feld(otp)
        quelle = "otp"
    elif gefunden:
        quelle, geheim = next(iter(gefunden.items()))
        code = geheim
        # „Takt;Stellen“, bei TrayTotp noch mit einer Adresse dahinter
        takt, stellen = [x.strip() for x in (eigene.get("TOTP Settings") or "").split(";")[:2] + ["", ""]][:2]
        stellen, takt = eigene.get("TimeOtp-Length") or stellen, eigene.get("TimeOtp-Period") or takt
        if stellen.upper() == "S":
            code = "steam://" + geheim
        elif any(x and not x.isdecimal() for x in (stellen, takt)):
            return code, frozenset({quelle})              # Einstellungen unverständlich: als Felder behalten
        elif any(eigene.get(k) for k in _OTP_EINSTELLUNGEN):
            code = _otpauth(geheim, stellen, takt, eigene.get("TimeOtp-Algorithm"))
    else:
        return None, frozenset()
    if (w := totp_werte(code))[-1] == "steam":
        code = "steam://" + w[0]                          # so versteht ihn auch Bitwarden
    # derselbe Code noch einmal in der anderen Schreibweise
    gleich = {k for k, g in gefunden.items() if totp_werte(g)[0] == totp_werte(code)[0]}
    felder = {quelle, *gleich}
    if gleich and gleich == set(gefunden):
        felder |= {k for k in _OTP_EINSTELLUNGEN if k in eigene}
        # weichen dort Stellen oder Takt vom Feld „otp“ ab, bleibt beides erhalten
        if quelle == "otp" and totp_werte(einmalcode(None, {k: v for k, v in eigene.items() if k != "otp"})[0]
                                          ) != totp_werte(code):
            felder = {"otp"}
    return code, frozenset(felder & set(eigene))


def otp_fuer_keepass(totp: str | None, name: str = "") -> str | None:
    """KeePassXC liest im Feld „otp“ nur otpauth-Adressen; Bitwarden speichert oft nur das Geheimnis."""
    totp = (totp or "").strip()
    if not totp or totp.lower().startswith("otpauth://") or (
            "://" not in totp and parse_qs(totp).get("key")):         # KeeOtp: key=…&step=…
        return totp or None
    titel = quote(name or "Tresorwart", safe="")
    if totp.lower().startswith("steam://"):
        return f"otpauth://totp/{titel}?" + urlencode({"secret": totp[8:], "encoder": "steam"})
    return f"otpauth://totp/{titel}?" + urlencode({"secret": totp.replace(" ", "").replace("-", "").upper()})


def hat_verweis(e) -> bool:
    """Benutzer oder Passwort verweist auf einen anderen Eintrag ({REF:…}, z. B. „Klonen mit Verweisen“)."""
    return any("{ref:" in (w or "").lower() for w in (e.username, e.password))


def _aufgeloest(kp, wert: str | None) -> str | None:
    """Feldverweise ersetzt; None = Verweis geht ins Leere."""
    if not wert or "{ref:" not in wert.lower() or kp is None:
        return wert or ""
    try:
        neu = kp.deref(wert)
    except Exception:  # noqa: BLE001
        return None
    return None if neu is None or "{ref:" in neu.lower() else neu      # nicht jede Verweisart wird unterstützt


def _felder(eigene: dict, otp_felder: frozenset[str]) -> list[tuple[str, str]]:
    """Eigene Felder ohne Adressen, Passkey und den schon erfassten Einmalcode."""
    return [(k, v) for k, v in eigene.items()
            if not k.startswith((*_ADRESS_FELDER, "KPEX_PASSKEY")) and k not in otp_felder]


def _inhalt(anhang) -> str | None:
    try:
        return hashlib.sha256(anhang.data).hexdigest()
    except Exception:  # noqa: BLE001 – Inhalt fehlt in der Datei
        return None


def als_item(e, kp=None) -> dict:
    eigene = dict(e.custom_properties or {})
    benutzer, passwort = _aufgeloest(kp, e.username), _aufgeloest(kp, e.password)
    if benutzer is None or passwort is None:        # Verweis ins Leere: wie ohne Passwort, nie übernehmen/löschen
        benutzer, passwort = benutzer or "", ""
    notizen = _aufgeloest(kp, e.notes)
    if notizen is None:
        notizen = e.notes
    urls = [_url(u)] if (u := _aufgeloest(kp, e.url)) else []
    for k, v in sorted(eigene.items()):
        if (k.startswith("KP2A_URL") or k.startswith("URL_")) and v:
            urls.append(_url(v))
    totp, otp_felder = einmalcode(e.otp, eigene)
    passkey = any(k.startswith("KPEX_PASSKEY") for k in eigene)
    return {
        "id": str(e.uuid),
        "type": 1,
        "_gruppe": (e.group.name or "") if e.group is not None and e.group != getattr(kp, "root_group", None) else "",
        "_ordner": "/".join(x for x in (e.group.path if e.group is not None else []) if x),
        "name": e.title or "",
        "creationDate": _iso(e.ctime),
        "revisionDate": _iso(e.mtime),
        # nur Merker, kein Inhalt (Dubletten-Prüfung) – EN: flags only, no content (duplicate review)
        "_hat_notizen": bool(notizen),
        "_beiwerk": merkmale(
            notizen, totp, _felder(eigene, otp_felder),
            [eigene.get("KPEX_PASSKEY_CREDENTIAL_ID") or eigene.get("KPEX_PASSKEY_GENERATED_USER_ID")] if passkey else [],
            [(a.filename, _inhalt(a)) for a in e.attachments or []]),
        "_hat_felder": bool(_felder(eigene, otp_felder)),
        "_hat_anhang": bool(e.attachments),
        "login": {
            "username": benutzer,
            "password": passwort,
            "totp": totp or None,
            "passwordRevisionDate": _iso(_pw_geaendert(e)),
            # nur ein anderes Passwort im Verlauf belegt eine Änderung; sonst ist es der Tag der Anlage/des Imports
            "_datum_belegt": any(h.password != e.password for h in (e.history or [])),
            "fido2Credentials": [{"credentialId": "keepassxc"}] if passkey else [],
            "uris": [{"uri": u} for u in urls if u],
        },
    }


def _gruppe_oder_none(kp, name):
    try:
        return getattr(kp, name)
    except Exception:  # noqa: BLE001 – z. B. fehlendes Meta/RecycleBinUUID
        return None


def _in_gruppe(eintrag, gruppe) -> bool:
    return _im_papierkorb(eintrag, gruppe)


def _vorlagen_gruppe(kp):
    """Gruppe für Eintragsvorlagen (Meta/EntryTemplatesGroup) – deren Einträge sind keine
    echten Zugänge."""
    try:
        knoten = kp.tree.find("Meta/EntryTemplatesGroup")
        text = (knoten.text or "").strip() if knoten is not None else ""
        if not text or base64.b64decode(text) == bytes(16):
            return None
        return kp.find_groups(uuid=uuid.UUID(bytes=base64.b64decode(text)), first=True)
    except Exception:  # noqa: BLE001
        return None


class KeePassClient:
    def __init__(self, datei: str, schluesseldatei: str | None = None):
        self.datei = os.path.expanduser(datei or "")
        self.schluesseldatei = os.path.expanduser(schluesseldatei) if schluesseldatei else None
        self._kp = None
        self._stand = None          # (mtime_ns, Größe) der geöffneten Datei
        self._sperre = threading.Lock()
        self.entsperrt = False
        self._sperr_nr = 0          # jedes Sperren zählt hoch: ein langsames Entsperren danach verfällt

    def _dateistand(self):
        """Stand der Datei: Zeit, Größe und Inhalt-Prüfsumme. Auf Dateisystemen mit grober Zeit
        (SMB, FUSE, exFAT) fiele ein gleich großes Speichern von KeePassXC sonst nicht auf."""
        import hashlib
        st = os.stat(self.datei)
        h = hashlib.sha256()
        with open(self.datei, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        return (st.st_mtime_ns, st.st_size, h.hexdigest())

    # --- wie BwClient --------------------------------------------------------
    def status(self) -> dict:
        # Fehlt die Datei nur vorübergehend (Sync-Ordner nicht eingehängt), bleibt das Konto
        # eingerichtet: „gesperrt“, Entsperren meldet dann „nicht gefunden“.
        return {"status": "unlocked" if self.entsperrt else ("locked" if self.datei else "unauthenticated"),
                "datei": self.datei, "schluesseldatei": self.schluesseldatei}

    def starten(self) -> None:
        pass

    def entsperren(self, passwort: str) -> None:
        try:
            from pykeepass import PyKeePass
            from pykeepass.exceptions import CredentialsError
        except ImportError as e:
            raise KeePassFehlt(INSTALLIEREN) from e
        if not Path(self.datei).is_file():
            raise BwFehler(tr("KeePass-Datei nicht gefunden"))
        if self.schluesseldatei and not Path(self.schluesseldatei).is_file():
            raise BwFehler(tr("Schlüsseldatei nicht gefunden"))
        with self._sperre:
            nr = self._sperr_nr
        try:
            stand = self._dateistand()
            kp = PyKeePass(self.datei, password=passwort or None, keyfile=self.schluesseldatei)
        except CredentialsError as e:
            raise FalschesPasswort(tr("Hauptpasswort oder Schlüsseldatei falsch")) from e
        except Exception as e:  # noqa: BLE001 – kaputte/fremde Datei
            raise BwFehler(tr("KeePass-Datei lässt sich nicht öffnen ({fehlerart})").format(
                fehlerart=type(e).__name__)) from e
        kp._password = kp._keyfile = None   # Passwort nicht für die ganze Sitzung behalten
        with self._sperre:
            if nr != self._sperr_nr:        # während der Schlüsselableitung gesperrt: verwerfen
                raise BwFehler(tr("Tresor wurde währenddessen gesperrt"))
            self._kp, self._stand = kp, stand
            self.entsperrt = True

    def synchronisieren(self) -> None:
        """Datei neu lesen, wenn sie sich geändert hat (KeePassXC, Sync) – mit dem
        abgeleiteten Schlüssel. Passt der nicht mehr (Passwort oder Salz geändert), sperren."""
        from pykeepass import PyKeePass
        from pykeepass.exceptions import CredentialsError
        with self._sperre:
            kp, stand = self._kp, self._stand
        if kp is None:
            raise BwFehler(tr("Tresor ist gesperrt"))
        try:
            neu_stand = self._dateistand()
        except OSError as e:
            raise BwFehler(tr("KeePass-Datei nicht gefunden")) from e
        if neu_stand == stand:
            return
        try:
            neu = PyKeePass(self.datei, transformed_key=kp.transformed_key,
                            keyfile=None)
        except CredentialsError as e:
            self.sperren()
            raise BwFehler(tr("KeePass-Datei wurde geändert – bitte neu entsperren")) from e
        except Exception as e:  # noqa: BLE001
            raise BwFehler(tr("KeePass-Datei neu lesen fehlgeschlagen ({fehlerart})").format(
                fehlerart=type(e).__name__)) from e
        neu._password = neu._keyfile = None
        with self._sperre:
            if self._kp is kp:
                self._kp, self._stand = neu, neu_stand

    def eintraege(self) -> list[dict]:
        with self._sperre:
            kp = self._kp
        if kp is None:
            raise BwFehler(tr("Tresor ist gesperrt"))
        try:
            papierkorb = _gruppe_oder_none(kp, "recyclebin_group")
            vorlagen = _vorlagen_gruppe(kp)
            return [als_item(e, kp) for e in kp.entries
                    if not _im_papierkorb(e, papierkorb) and not _in_gruppe(e, vorlagen)]
        except BwFehler:
            raise
        except Exception as e:  # noqa: BLE001
            raise BwFehler(tr("KeePass-Einträge lesen fehlgeschlagen ({fehlerart})").format(
                fehlerart=type(e).__name__)) from e

    def sperren(self) -> None:
        with self._sperre:
            self._sperr_nr += 1
            self._kp = self._stand = None
            self.entsperrt = False

    def beenden(self) -> None:
        self.sperren()

    def abmelden(self) -> None:
        self.sperren()
