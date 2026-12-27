"""Liest ein Firefox-Profil über NSS (libnss3) – als eigener Prozess aufgerufen.

    main([PROFILORDNER, KOPIERORDNER])        (Hauptpasswort als erste Zeile auf stdin)
    main([PROFILORDNER, KOPIERORDNER, GUID])  ein einzelner Zugang im Klartext (zum Übernehmen)
    main([PROFILORDNER, KOPIERORDNER, "--verschluesseln"])  zweite stdin-Zeile: JSON-Liste von
        Texten → {"werte": [base64 …]} (zum Schreiben in logins.json, Firefox als Haupttresor)

Gibt JSON auf stdout aus: {"eintraege": [{uri, benutzer, sha1, staerke, geaendert_ms}]} oder
{"fehler": "..."}. Im Normalfall verlassen Klartext-Passwörter diesen Prozess nie; nur im
Einzelmodus geht genau ein Zugang über die Pipe an den aufrufenden Prozess (nie auf die Platte). Das Profil wird vorher
in KOPIERORDNER (privat, im Arbeitsspeicher; legt der aufrufende Prozess an und löscht ihn)
kopiert – der laufende Firefox bleibt unberührt. NSS startet nur lesend und ohne die
PKCS#11-Module des Profils (keine Smartcard-Treiber o. Ä. im Prozess mit Klartext).
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import json
import os
import shutil
import sys

from tresorwart import domains, staerke
from tresorwart.modell import sha1_hex

DATEIEN = ("key4.db", "cert9.db", "logins.json")
# NSS_INIT_READONLY | NOMODDB | NOROOTINIT | OPTIMIZESPACE (ohne pkcs11.txt: keine Fremdmodule)
NSS_FLAGS = 0x01 | 0x04 | 0x10 | 0x20


class SECItem(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint), ("data", ctypes.POINTER(ctypes.c_ubyte)), ("len", ctypes.c_uint)]


class Fehler(Exception):
    pass


def _nss():
    for name in ("nss3", "libnss3.so"):
        pfad = ctypes.util.find_library(name) or name
        try:
            lib = ctypes.CDLL(pfad)
            break
        except OSError:
            continue
    else:
        raise Fehler("libnss3 fehlt (Paket nss)")
    lib.NSS_Initialize.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                   ctypes.c_uint]
    lib.NSS_Initialize.restype = ctypes.c_int
    lib.PK11_GetInternalKeySlot.restype = ctypes.c_void_p
    lib.PK11_NeedLogin.argtypes = [ctypes.c_void_p]
    lib.PK11_NeedLogin.restype = ctypes.c_int
    lib.PK11_CheckUserPassword.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.PK11_CheckUserPassword.restype = ctypes.c_int
    lib.PK11_FreeSlot.argtypes = [ctypes.c_void_p]
    lib.PK11SDR_Decrypt.argtypes = [ctypes.POINTER(SECItem), ctypes.POINTER(SECItem), ctypes.c_void_p]
    lib.PK11SDR_Decrypt.restype = ctypes.c_int
    lib.PK11SDR_Encrypt.argtypes = [ctypes.POINTER(SECItem)] * 3 + [ctypes.c_void_p]
    lib.PK11SDR_Encrypt.restype = ctypes.c_int
    lib.SECITEM_ZfreeItem.argtypes = [ctypes.POINTER(SECItem), ctypes.c_int]
    lib.NSS_Shutdown.restype = ctypes.c_int
    return lib


def _entschluesseln(nss, b64: str) -> str:
    roh = base64.b64decode(b64)
    puffer = ctypes.create_string_buffer(roh, len(roh))
    ein = SECItem(0, ctypes.cast(puffer, ctypes.POINTER(ctypes.c_ubyte)), len(roh))
    aus = SECItem(0, None, 0)
    if nss.PK11SDR_Decrypt(ctypes.byref(ein), ctypes.byref(aus), None) != 0:
        raise Fehler("entschlüsseln")
    try:
        return ctypes.string_at(aus.data, aus.len).decode("utf-8")
    finally:
        nss.SECITEM_ZfreeItem(ctypes.byref(aus), 0)


def _verschluesseln(nss, text: str) -> str:
    roh = text.encode("utf-8")
    puffer = ctypes.create_string_buffer(roh, len(roh))
    ein = SECItem(0, ctypes.cast(puffer, ctypes.POINTER(ctypes.c_ubyte)), len(roh))
    aus = SECItem(0, None, 0)
    if nss.PK11SDR_Encrypt(ctypes.byref(SECItem(0, None, 0)), ctypes.byref(ein), ctypes.byref(aus), None) != 0:
        raise Fehler("verschlüsseln")
    try:
        return base64.b64encode(ctypes.string_at(aus.data, aus.len)).decode("ascii")
    finally:
        nss.SECITEM_ZfreeItem(ctypes.byref(aus), 0)


def lesen(profil: str, tmp: str, hauptpasswort: str, staerke_fn, nur: str | None = None,
          verschluesseln: list[str] | None = None):
    for d in DATEIEN:
        if os.path.isfile(os.path.join(profil, d)):
            shutil.copyfile(os.path.join(profil, d), os.path.join(tmp, d))
    if not os.path.isfile(os.path.join(tmp, "key4.db")):
        raise Fehler("key4.db fehlt (sehr altes Profil?)")
    with open(os.path.join(tmp, "logins.json"), encoding="utf-8") as f:
        # chrome://FirefoxAccounts ist die Sync-Anmeldung des Browsers selbst, kein Zugang des Nutzers
        # EN: chrome://FirefoxAccounts is the browser's own sync login, not a user login
        logins = [lg for lg in json.load(f).get("logins", []) if not (lg.get("hostname") or "").startswith("chrome://")]
    nss = _nss()
    if nss.NSS_Initialize(("sql:" + tmp).encode(), b"", b"", b"secmod.db", NSS_FLAGS) != 0:
        raise Fehler("NSS startet nicht")
    try:
        slot = nss.PK11_GetInternalKeySlot()
        try:
            if nss.PK11_NeedLogin(slot) and nss.PK11_CheckUserPassword(
                    slot, (hauptpasswort or "").encode("utf-8")) != 0:
                raise Fehler("hauptpasswort")
        finally:
            nss.PK11_FreeSlot(slot)
        if verschluesseln is not None:
            werte = [_verschluesseln(nss, t) for t in verschluesseln]
            # Gegenprobe: lässt sich mit demselben Schlüssel wieder lesen
            if [_entschluesseln(nss, w) for w in werte] != verschluesseln:
                raise Fehler("Gegenprobe fehlgeschlagen")
            return werte
        if nur is not None:
            for lg in logins:
                if nur in (lg.get("guid"), str(lg.get("id") or "")):
                    return {"uri": lg.get("hostname") or "", "benutzer": _entschluesseln(nss, lg["encryptedUsername"]),
                            "passwort": _entschluesseln(nss, lg["encryptedPassword"]),
                            "geaendert_ms": lg.get("timePasswordChanged") or lg.get("timeCreated")}
            raise Fehler("nicht gefunden")
        out, unlesbar = [], 0
        for lg in logins:
            try:
                benutzer = _entschluesseln(nss, lg["encryptedUsername"])
                pw = _entschluesseln(nss, lg["encryptedPassword"])
            except (Fehler, KeyError, ValueError):
                unlesbar += 1
                continue
            uri = lg.get("hostname") or ""
            hinweise = [h for h in (benutzer, domains.host_aus_uri(uri) or "") if h]
            out.append({"uri": uri, "benutzer": benutzer, "ref": lg.get("guid") or str(lg.get("id") or ""),
                        "sha1": sha1_hex(pw) if pw else None,
                        "staerke": staerke_fn(pw, hinweise) if pw else None,
                        "geaendert_ms": lg.get("timePasswordChanged") or lg.get("timeCreated"),
                        # beim Import sind beide Zeiten gleich; eine Minute Luft
                        "belegt": bool(lg.get("timePasswordChanged") and lg.get("timeCreated")
                                       and lg["timePasswordChanged"] - lg["timeCreated"] > 60_000)})
            pw = None  # noqa: F841
        if logins and not out:
            raise Fehler("keine Anmeldedaten entschlüsselbar")
        return out, unlesbar
    finally:
        nss.NSS_Shutdown()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 3) or not os.path.isdir(argv[1]):
        print(json.dumps({"fehler": "Aufruf: PROFIL KOPIERORDNER [GUID]"}))
        return 2
    hp = sys.stdin.readline().rstrip("\n")
    try:
        if len(argv) == 3 and argv[2] == "--verschluesseln":
            texte = json.loads(sys.stdin.readline() or "[]")
            if not isinstance(texte, list) or not all(isinstance(t, str) for t in texte):
                raise Fehler("Eingabe")
            print(json.dumps({"werte": lesen(argv[0], argv[1], hp, None, verschluesseln=texte)}))
            return 0
        if len(argv) == 3:
            print(json.dumps({"klartext": lesen(argv[0], argv[1], hp, None, nur=argv[2])}))
            return 0
        fn, _ = staerke.bewerter()
        eintraege, unlesbar = lesen(argv[0], argv[1], hp, fn)
    except Fehler as e:
        print(json.dumps({"fehler": str(e)}))
        return 1
    except (OSError, ValueError) as e:
        print(json.dumps({"fehler": type(e).__name__}))
        return 1
    print(json.dumps({"eintraege": eintraege, "unlesbar": unlesbar}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
