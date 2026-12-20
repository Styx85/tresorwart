"""USB-Schlüssel ohne Berühren: Challenge-Response (HMAC-SHA1) mit Nitrokey 3 oder YubiKey 5.

Der PC stellt eine gespeicherte Zufallsaufgabe, der Stick rechnet mit seinem Geheimnis die Antwort
aus. Daraus entsteht ein Schlüssel, mit dem ein Passwort versiegelt auf der Platte liegt. Ohne den
Stick ist die Datei wertlos; das Geheimnis verlässt den Stick nie. Jeder Stick hat sein eigenes
Geheimnis und seinen eigenen Eintrag; nach einem Verlust die Ablage löschen und neu einrichten.

Bewusst ohne GTK und ohne i18n, nur Standardbibliothek (cryptography erst beim Versiegeln): das
Modul läuft auch als root beim Systemstart. Fehlertexte übersetzt die Oberfläche anhand von `art`.
EN: touch-free USB key support via PC/SC challenge-response; see class docstrings.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Callable

# Nitrokey 3 (Secrets-App) meldet sich unter der OATH-Kennung, der YubiKey unter der OTP-Kennung
AID_NITROKEY = bytes.fromhex("a0000005272101")
AID_YUBIKEY = bytes.fromhex("a0000005272001")
PLATZ = 0x38                       # HMAC-Platz 2 (Platz 1 ist beim YubiKey ab Werk belegt)
PLATZ_NAME = b"HmacSlot2"
AUFGABE_LEN = 32
VERSION = 1


class StickFehler(Exception):
    """art: kein_dienst | kein_stick | mehrere | belegt | leer | beruehren | karte | unbekannt | datei"""

    def __init__(self, art: str, text: str = ""):
        super().__init__(text or art)
        self.art = art
        self.ohne_leser = False        # „kein_stick“, weil gar keine Karte da war (nicht: eine andere)


# ------------------------------------------------------------------ PC/SC (libpcsclite per ctypes)
_DWORD = ctypes.c_ulong
_LONG = ctypes.c_long
_OK = 0
_E_TIMEOUT = 0x8010000A
_E_SHARING = 0x8010000B
_E_NO_READERS = 0x8010002E
_PRESENT = 0x20
_PNP = b"\\\\?PnP?\\Notification"


class _ReaderState(ctypes.Structure):
    _fields_ = [("szReader", ctypes.c_char_p), ("pvUserData", ctypes.c_void_p), ("dwCurrentState", _DWORD),
                ("dwEventState", _DWORD), ("cbAtr", _DWORD), ("rgbAtr", ctypes.c_ubyte * 33)]


class _IoRequest(ctypes.Structure):
    _fields_ = [("dwProtocol", ctypes.c_ulong), ("cbPciLength", ctypes.c_ulong)]


_bib = None


def _pcsc():
    global _bib
    if _bib is None:
        try:
            b = ctypes.CDLL("libpcsclite.so.1")
        except OSError as e:
            raise StickFehler("kein_dienst", "libpcsclite fehlt") from e
        h, p = _LONG, ctypes.POINTER
        for name, args in {
            "SCardEstablishContext": [_DWORD, ctypes.c_void_p, ctypes.c_void_p, p(h)],
            "SCardReleaseContext": [h],
            "SCardListReaders": [h, ctypes.c_char_p, ctypes.c_char_p, p(_DWORD)],
            "SCardGetStatusChange": [h, _DWORD, p(_ReaderState), _DWORD],
            "SCardConnect": [h, ctypes.c_char_p, _DWORD, _DWORD, p(h), p(_DWORD)],
            "SCardDisconnect": [h, _DWORD],
            "SCardBeginTransaction": [h],
            "SCardEndTransaction": [h, _DWORD],
            "SCardTransmit": [h, p(_IoRequest), ctypes.c_char_p, _DWORD, p(_IoRequest), ctypes.c_char_p, p(_DWORD)],
        }.items():
            f = getattr(b, name)
            f.argtypes, f.restype = args, _LONG
        _bib = b
    return _bib


def _rc(wert: int) -> int:
    return wert & 0xFFFFFFFF


class Pcsc:
    """Eine PC/SC-Sitzung. Ein Objekt gehört immer genau einem Thread."""

    def __init__(self):
        self._b = _pcsc()
        self._ctx = _LONG()
        rc = _rc(self._b.SCardEstablishContext(2, None, None, ctypes.byref(self._ctx)))
        if rc != _OK:
            raise StickFehler("kein_dienst", f"pcscd nicht erreichbar (0x{rc:08x})")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._b.SCardReleaseContext(self._ctx)

    def leser(self) -> list[bytes]:
        for _ in range(3):          # zwischen Größe und Inhalt kann ein Leser dazukommen
            n = _DWORD(0)
            rc = _rc(self._b.SCardListReaders(self._ctx, None, None, ctypes.byref(n)))
            if rc == _E_NO_READERS:
                return []
            if rc == _OK:
                puffer = ctypes.create_string_buffer(n.value)
                rc = _rc(self._b.SCardListReaders(self._ctx, None, puffer, ctypes.byref(n)))
                if rc == _OK:
                    return [t for t in puffer.raw[:n.value].split(b"\0") if t]
                if rc == _E_NO_READERS:
                    return []
        raise StickFehler("kein_dienst", f"Leser nicht abfragbar (0x{rc:08x})")

    def mit_karte(self) -> list[bytes]:
        """Leser, in denen gerade eine Karte (= ein Stick) steckt."""
        namen = self.leser()
        if not namen:
            return []
        st = (_ReaderState * len(namen))()
        for s, n in zip(st, namen):
            s.szReader = n
        rc = _rc(self._b.SCardGetStatusChange(self._ctx, 0, st, len(namen)))
        if rc not in (_OK, _E_TIMEOUT):
            raise StickFehler("kein_dienst", f"Status nicht abfragbar (0x{rc:08x})")
        return [n for s, n in zip(st, namen) if s.dwEventState & _PRESENT]

    def warten(self, bekannt: list[bytes], ms: int) -> None:
        """Kehrt zurück, sobald sich an den Lesern etwas ändert, spätestens nach ms."""
        st = (_ReaderState * (len(bekannt) + 1))()
        for s, n in zip(st, bekannt):
            s.szReader, s.dwCurrentState = n, _PRESENT
        st[len(bekannt)].szReader = _PNP
        # Zustand der bekannten Leser einmal holen, sonst käme der Aufruf sofort zurück
        if bekannt:
            self._b.SCardGetStatusChange(self._ctx, 0, st, len(bekannt))
            for s in st[:len(bekannt)]:
                if not s.dwEventState & _PRESENT:
                    return
        voll = (_ReaderState * (len(bekannt) + 1))()
        for neu, alt in zip(voll, st):
            neu.szReader, neu.dwCurrentState = alt.szReader, alt.dwEventState & ~0x2
        rc = _rc(self._b.SCardGetStatusChange(self._ctx, ms, voll, len(voll)))
        if rc not in (_OK, _E_TIMEOUT):
            raise StickFehler("kein_dienst", f"Warten fehlgeschlagen (0x{rc:08x})")

    def verbinden(self, leser: bytes) -> "Karte":
        return Karte(self._b, self._ctx, leser)


class Karte:
    """Geteilte Verbindung zu einem Stick, für die Dauer des with-Blocks allein (Transaktion).
    Achtung: hält ein anderes Programm die Karte, wartet libpcsclite hier unbegrenzt → mit_frist()."""

    def __init__(self, b, ctx, leser: bytes):
        self._b, self._h, proto = b, _LONG(), _DWORD()
        rc = _rc(b.SCardConnect(ctx, leser, 2, 3, ctypes.byref(self._h), ctypes.byref(proto)))
        if rc != _OK:
            raise StickFehler("belegt" if rc == _E_SHARING else "karte", f"Verbinden: 0x{rc:08x}")
        self._pci = _IoRequest(proto.value, ctypes.sizeof(_IoRequest))

    def __enter__(self):
        rc = _rc(self._b.SCardBeginTransaction(self._h))
        if rc != _OK:
            self._b.SCardDisconnect(self._h, 0)
            raise StickFehler("belegt" if rc == _E_SHARING else "karte", f"Transaktion: 0x{rc:08x}")
        return self

    def __exit__(self, *_):
        self._b.SCardEndTransaction(self._h, 0)
        self._b.SCardDisconnect(self._h, 0)       # Karte nicht zurücksetzen

    def senden(self, apdu: bytes) -> tuple[bytes, int]:
        puffer, n = ctypes.create_string_buffer(4096), _DWORD(4096)
        rc = _rc(self._b.SCardTransmit(self._h, ctypes.byref(self._pci), apdu, len(apdu), None, puffer,
                                       ctypes.byref(n)))
        if rc != _OK or n.value < 2:
            raise StickFehler("karte", f"Übertragung: 0x{rc:08x}")
        roh = puffer.raw[:n.value]
        return roh[:-2], int.from_bytes(roh[-2:], "big")


# ------------------------------------------------------------------ Sprache des Sticks
def _apdu(ins: int, p1: int, p2: int, daten: bytes) -> bytes:
    return bytes((0, ins, p1, p2, len(daten))) + daten + b"\0"


def waehlen(karte) -> str | None:
    """Passende Anwendung auf dem Stick wählen: „nitrokey“, „yubikey“ oder None (andere Karte)."""
    for art, aid in (("yubikey", AID_YUBIKEY), ("nitrokey", AID_NITROKEY)):
        if karte.senden(_apdu(0xA4, 4, 0, aid))[1] == 0x9000:
            return art
    return None


def neue_aufgabe() -> bytes:
    while True:
        a = secrets.token_bytes(AUFGABE_LEN)
        if a[-1] != 64 - AUFGABE_LEN:      # sonst hielte der YubiKey das letzte Byte für Füllung
            return a


def fragen(karte, aufgabe: bytes) -> bytes:
    """Antwort des Sticks (20 Byte). StickFehler „leer“: Platz noch nicht eingerichtet."""
    fuell = 64 - len(aufgabe)
    daten, sw = karte.senden(_apdu(0x01, PLATZ, 0, aufgabe + bytes([fuell]) * fuell))
    if sw >> 8 == 0x61:
        daten, sw = karte.senden(bytes((0, 0xC0, 0, 0, sw & 0xFF)))
    if sw == 0x6A82:
        raise StickFehler("leer", "HMAC-Platz 2 ist leer")
    if sw == 0x9000 and not daten:          # so antwortet ein YubiKey mit leerem Platz
        raise StickFehler("leer", "HMAC-Platz 2 ist leer")
    if sw == 0x6985:
        raise StickFehler("beruehren", "Platz 2 verlangt eine Berührung")
    if sw != 0x9000 or len(daten) != 20:
        raise StickFehler("karte", f"Antwort 0x{sw:04x}, {len(daten)} Byte")
    return daten


def platz_einrichten(karte) -> None:
    """Zufallsgeheimnis auf den leeren Platz 2 eines Nitrokey legen (es gibt davon keine Kopie).
    Einen belegten Platz überschreibt die Firmware nicht, sie lehnt ab."""
    wert = bytes((0x41, 6)) + secrets.token_bytes(20)         # 0x41 = HMAC mit SHA-1
    daten = bytes((0x71, len(PLATZ_NAME))) + PLATZ_NAME + bytes((0x73, len(wert))) + wert
    _, sw = karte.senden(_apdu(0x01, 0, 0, daten))
    if sw != 0x9000:
        raise StickFehler("karte", f"Einrichten abgelehnt (0x{sw:04x})")


# ------------------------------------------------------------------ Versiegeln
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _schluessel(antwort: bytes, salz: bytes, zweck: str) -> bytes:
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(SHA256(), 32, salz, b"tresorwart-stick:" + zweck.encode()).derive(antwort)


_FUELL = 128       # Klartext auffüllen, damit die Datei die Passwortlänge nicht verrät


def versiegeln(antwort: bytes, aufgabe: bytes, klartext: str, zweck: str) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salz, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    roh = klartext.encode()
    if b"\0" in roh:
        raise ValueError("Nullzeichen im Passwort")
    roh += b"\0" * (-len(roh) % _FUELL)
    chiffrat = AESGCM(_schluessel(antwort, salz, zweck)).encrypt(nonce, roh, zweck.encode())
    return {"aufgabe": _b64(aufgabe), "salz": _b64(salz), "nonce": _b64(nonce), "chiffrat": _b64(chiffrat)}


def oeffnen(antwort: bytes, e: dict, zweck: str) -> str | None:
    """Klartext, oder None, wenn die Antwort nicht von diesem Stick stammt."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salz, nonce, chiffrat = (base64.b64decode(e[k]) for k in ("salz", "nonce", "chiffrat"))
    try:
        roh = AESGCM(_schluessel(antwort, salz, zweck)).decrypt(nonce, chiffrat, zweck.encode())
        return roh.rstrip(b"\0").decode()
    except InvalidTag:
        return None


def pruefwert(antwort: bytes, aufgabe: bytes) -> dict:
    """Nur zum Wiedererkennen (Systemstart): daraus lässt sich nichts entschlüsseln."""
    salz = secrets.token_bytes(16)
    return {"aufgabe": _b64(aufgabe), "salz": _b64(salz), "pruef": _b64(hashlib.sha256(salz + antwort).digest())}


def erkennt(antwort: bytes, e: dict) -> bool:
    soll = hashlib.sha256(base64.b64decode(e["salz"]) + antwort).digest()
    return hmac.compare_digest(soll, base64.b64decode(e["pruef"]))


# ------------------------------------------------------------------ Datei mit einem Eintrag je Stick
def laden(pfad: Path) -> dict:
    """Leere Ablage, wenn es die Datei nicht gibt; StickFehler „datei“, wenn sie unlesbar ist."""
    try:
        d = json.loads(Path(pfad).read_text())
    except FileNotFoundError:
        return {"version": VERSION, "sticks": []}
    except (OSError, ValueError) as e:
        raise StickFehler("datei", "Stick-Datei unlesbar") from e
    if not isinstance(d, dict) or d.get("version") != VERSION or not isinstance(d.get("sticks"), list):
        raise StickFehler("datei", "Stick-Datei hat ein unbekanntes Format")
    return d


def speichern(pfad: Path, d: dict) -> None:
    pfad = Path(pfad)
    pfad.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = pfad.with_name(f".{pfad.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(d, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, pfad)
    except BaseException:
        os.unlink(tmp)
        raise


# ------------------------------------------------------------------ Vorgänge über alle Leser
def _suche(sitzung, eintraege: list[dict], passt: Callable[[bytes, dict], object]):
    """(Leser, Eintrag, Ergebnis) des ersten Sticks, dessen Antwort zu einem Eintrag passt.
    StickFehler: „kein_stick“ (nichts Passendes gesteckt), „unbekannt“ (fremder Stick) oder der
    Fehler, der die Prüfung verhindert hat („belegt“/„karte“ – ein neuer Versuch kann helfen)."""
    gescheitert = fremd = None
    da = sitzung.mit_karte()
    for leser in da:
        try:
            with sitzung.verbinden(leser) as karte:
                if waehlen(karte) is None:
                    continue
                for e in eintraege:
                    erg = passt(fragen(karte, base64.b64decode(e["aufgabe"])), e)
                    if erg is not None and erg is not False:
                        return leser, e, erg
                fremd = StickFehler("unbekannt", "Stick ist nicht eingerichtet")
        except StickFehler as f:
            if f.art in ("leer", "beruehren"):
                fremd = StickFehler("unbekannt", "Stick ist nicht eingerichtet")
            else:
                gescheitert = f
        except (KeyError, TypeError, ValueError) as f:
            raise StickFehler("datei", "Stick-Datei beschädigt") from f
    keiner = StickFehler("kein_stick", "kein Stick gesteckt")
    keiner.ohne_leser = not da
    raise gescheitert or fremd or keiner


def aufschliessen(sitzung, ablage: dict, zweck: str):
    """(Leser, Klartext) mit dem gesteckten Stick."""
    leser, _, klar = _suche(sitzung, ablage["sticks"], lambda a, e: oeffnen(a, e, zweck))
    return leser, klar


def wiedererkennen(sitzung, ablage: dict) -> bytes:
    """Leser mit einem bekannten Stick (Einträge aus pruefwert())."""
    return _suche(sitzung, ablage["sticks"], erkennt)[0]


def einziger_stick(sitzung) -> bytes:
    """Leser des einen gesteckten Sticks – beim Einrichten darf nur einer stecken."""
    passend, fehler = [], None
    for leser in sitzung.mit_karte():
        try:
            with sitzung.verbinden(leser) as karte:
                if waehlen(karte):
                    passend.append(leser)
        except StickFehler as f:
            fehler = f
    if len(passend) > 1:
        raise StickFehler("mehrere", "mehrere Sticks gesteckt")
    if not passend:
        raise fehler or StickFehler("kein_stick", "kein Stick gesteckt")
    return passend[0]


def aufnehmen(sitzung, leser: bytes, eintraege: Callable[[bytes, bytes], dict]) -> dict:
    """Stick (bei Bedarf Platz 2) einrichten und seinen Eintrag bauen: eintraege(antwort, aufgabe)."""
    aufgabe = neue_aufgabe()
    with sitzung.verbinden(leser) as karte:
        art = waehlen(karte)
        if art is None:
            raise StickFehler("kein_stick", "Stick wird nicht unterstützt")
        try:
            antwort = fragen(karte, aufgabe)
        except StickFehler as f:
            if f.art != "leer" or art != "nitrokey":
                raise
            platz_einrichten(karte)
            antwort = fragen(karte, aufgabe)
        if fragen(karte, aufgabe) != antwort:       # antwortet er nicht gleichbleibend, taugt er nicht
            raise StickFehler("karte", "Stick antwortet uneinheitlich")
    return eintraege(antwort, aufgabe)


def ersetzen(ablage: dict, sitzung, leser: bytes, neu: dict, passt: Callable[[bytes, dict], object]) -> None:
    """Eintrag dieses Sticks austauschen bzw. anhängen; Einträge anderer Sticks bleiben."""
    behalten = []
    with sitzung.verbinden(leser) as karte:
        if waehlen(karte) is None:
            raise StickFehler("karte", "Stick wurde gewechselt")
        try:
            for e in ablage["sticks"]:
                erg = passt(fragen(karte, base64.b64decode(e["aufgabe"])), e)
                if erg is None or erg is False:
                    behalten.append(e)
        except (KeyError, TypeError, ValueError) as f:
            raise StickFehler("datei", "Stick-Datei beschädigt") from f
    ablage["sticks"] = behalten + [neu]


def mit_frist(arbeit: Callable[[], object], sekunden: float):
    """arbeit() in einem eigenen Thread; StickFehler „belegt“, wenn sie nicht rechtzeitig fertig wird
    (ein anderes Programm hält den Stick fest). Der Thread endet, sobald der Stick frei ist."""
    erg: list = []

    def lauf():
        try:
            erg.append((arbeit(), None))
        except Exception as f:  # noqa: BLE001 – wird beim Aufrufer geworfen
            erg.append((None, f))
    t = threading.Thread(target=lauf, name="stick-frage", daemon=True)
    t.start()
    t.join(sekunden)
    if not erg:
        raise StickFehler("belegt", "Stick wird von einem anderen Programm benutzt")
    wert, fehler = erg[0]
    if fehler:
        raise fehler
    return wert


def usb_gesteckt(wurzel: str = "/sys/bus/usb/devices") -> bool:
    """Steckt ein Stick, der infrage kommt? Nur ein Blick auf die USB-Kennungen, ohne ihn anzusprechen
    (ein SELECT würde z. B. GnuPGs PIN-Zustand löschen)."""
    for d in Path(wurzel).glob("*/idVendor"):
        try:
            kennung = d.read_text().strip(), (d.parent / "idProduct").read_text().strip()
        except OSError:
            continue
        if kennung == ("20a0", "42b2") or kennung[0] == "1050":       # Nitrokey 3; Yubico
            return True
    return False


# ------------------------------------------------------------------ Überwachen
class Waechter:
    """Beobachtet in einem eigenen Thread, ob ein bekannter Stick steckt.

    erkennen(sitzung) liefert den Leser oder wirft StickFehler; melden(bool) wird bei jeder Änderung
    aufgerufen (im Thread des Wächters), beim Start einmal mit dem Anfangszustand. Im Zweifel gilt
    der Stick als abgezogen: lieber einmal zu viel sperren."""

    VERSUCHE = 4                   # kurze Störungen (Stick gerade von GnuPG belegt) nicht als Abziehen werten
    PAUSE_S = 0.4
    TAKT_MS = 2000
    WIEDER_S = 10

    def __init__(self, erkennen: Callable[[object], bytes], melden: Callable[[bool], None], sitzung=None):
        self._erkennen, self._melden, self._sitzung = erkennen, melden, sitzung or Pcsc
        self._ende = threading.Event()
        self._neu = threading.Event()
        self._danach: list[Callable[[], None]] = []
        self.steckt: bool | None = None
        self.lebenszeichen = time.monotonic()    # bleibt stehen, wenn ein PC/SC-Aufruf hängt
        self._thread = threading.Thread(target=self._lauf, name="stick", daemon=True)

    def starten(self) -> "Waechter":
        self._thread.start()
        return self

    def beenden(self) -> None:
        self._ende.set()

    def neu_pruefen(self, danach: Callable[[], None]) -> None:
        """Beim nächsten Takt frisch fragen (z. B. nach dem Ruhezustand), dann danach() aufrufen."""
        self._danach.append(danach)
        self._neu.set()

    def _setzen(self, steckt: bool) -> None:
        if steckt != self.steckt and not self._ende.is_set():
            self.steckt = steckt
            self._melden(steckt)

    def _suchen(self, s, jetzt: list[bytes]) -> tuple[bytes | None, float | None]:
        """(Leser des bekannten Sticks oder None, in wie vielen Sekunden nochmal fragen – None = erst
        nach dem Umstecken); bei einer Störung gleich mehrere Versuche."""
        belegt = False
        for nr in range(self.VERSUCHE):
            if nr and self._ende.wait(self.PAUSE_S):
                return None, None
            try:
                return self._erkennen(s), None
            except StickFehler as f:
                if f.art in ("kein_stick", "unbekannt", "datei"):
                    return None, (0 if f.ohne_leser and jetzt else None)      # eben noch da, kurz weg: nochmal fragen
                if f.art == "kein_dienst":
                    raise
                belegt = f.art == "belegt"
        # Unverständliche Antwort (z. B. nach dem Aufwachen noch nicht bereit): mit Abstand weiterfragen
        return None, (0 if belegt else self.WIEDER_S)

    def _lauf(self) -> None:
        ausfaelle = 0
        while not self._ende.is_set():
            self.lebenszeichen = time.monotonic()
            try:
                with self._sitzung() as s:
                    bekannt: list[bytes] | None = None
                    mein: bytes | None = None
                    wieder: float | None = None          # Zeitpunkt, zu dem ohne Umstecken neu gefragt wird
                    while not self._ende.is_set():
                        self.lebenszeichen = time.monotonic()
                        jetzt = s.mit_karte()
                        if mein is not None and mein not in jetzt:
                            mein = None
                            self._setzen(False)            # sofort, ohne weitere Versuche
                        # ein erkannter Stick, der nie weg war, wird nicht neu befragt, nur weil
                        # irgendein anderer Leser dazukam
                        if self._neu.is_set() or (mein is None and (
                                jetzt != bekannt or (wieder is not None and time.monotonic() >= wieder))):
                            self._neu.clear()
                            # nur wer vor dieser Frage gewartet hat, bekommt ihr Ergebnis
                            wartende, self._danach = self._danach, []
                            try:
                                mein, pause = self._suchen(s, jetzt)
                                self._setzen(mein is not None)
                                wieder = None if pause is None else time.monotonic() + pause
                                # während der Suche umgesteckt: im nächsten Takt nochmal
                                bekannt = jetzt if s.mit_karte() == jetzt else None
                            except Exception:
                                self._danach[:0] = wartende        # sie warten weiter auf eine Antwort
                                self._neu.set()
                                raise
                            for danach in wartende:
                                danach()
                        else:
                            bekannt = jetzt
                        ausfaelle = 0
                        s.warten(jetzt, self.TAKT_MS)
            except StickFehler:
                # Dienst weg (z. B. Neustart nach Update): kurz Zeit geben, dann gilt der Stick als fort
                ausfaelle += 1
                if ausfaelle >= 3:
                    self._setzen(False)
                self._ende.wait(1.0 if ausfaelle < 10 else 10.0)
            except Exception:  # noqa: BLE001 – ein Fehler hier darf nie „Stick steckt“ stehen lassen
                self._setzen(False)
                self._ende.wait(2.0)


def warte_auf_stick(erkennen: Callable[[object], bytes], ohne_leser_s: float, hoechstens_s: float,
                    sitzung=None) -> bool:
    """Systemstart: USB braucht einen Moment. Ohne jeden Leser nach ohne_leser_s aufgeben."""
    anfang = time.monotonic()
    while True:
        leser = False
        try:
            with (sitzung or Pcsc)() as s:
                leser = bool(s.mit_karte())
                erkennen(s)
                return True
        except StickFehler as f:
            if f.art in ("datei",):
                return False
        if time.monotonic() - anfang >= (hoechstens_s if leser else ohne_leser_s):
            return False
        time.sleep(0.2)
