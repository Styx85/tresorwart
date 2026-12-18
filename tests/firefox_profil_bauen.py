"""Baut ein erfundenes Firefox-Profil (key4.db + logins.json) für Tests.

    python firefox_profil_bauen.py ORDNER HAUPTPASSWORT < eintraege.json
eintraege.json: [{"uri":..., "benutzer":..., "passwort":..., "geaendert_ms":...}]
Eigener Prozess, weil NSS pro Prozess nur einmal geöffnet werden kann.
"""
import base64
import ctypes
import json
import os
import subprocess
import sys
import tempfile


class SECItem(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint), ("data", ctypes.POINTER(ctypes.c_ubyte)), ("len", ctypes.c_uint)]


def main():
    ordner, hp = sys.argv[1], sys.argv[2]
    eintraege = json.load(sys.stdin)
    os.makedirs(ordner, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", delete=False) as pf:
        pf.write(hp + "\n")
    try:
        subprocess.run(["certutil", "-N", "-d", "sql:" + ordner, "-f", pf.name] if hp
                       else ["certutil", "-N", "-d", "sql:" + ordner, "--empty-password"], check=True,
                       capture_output=True)
    finally:
        os.unlink(pf.name)
    nss = ctypes.CDLL("libnss3.so")
    nss.NSS_InitReadWrite.argtypes = [ctypes.c_char_p]
    assert nss.NSS_InitReadWrite(("sql:" + ordner).encode()) == 0
    nss.PK11_GetInternalKeySlot.restype = ctypes.c_void_p
    nss.PK11_CheckUserPassword.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    nss.PK11SDR_Encrypt.argtypes = [ctypes.POINTER(SECItem)] * 3 + [ctypes.c_void_p]
    slot = nss.PK11_GetInternalKeySlot()
    assert nss.PK11_CheckUserPassword(slot, hp.encode()) == 0

    def enc(text):
        roh = text.encode()
        buf = ctypes.create_string_buffer(roh, len(roh))
        ein = SECItem(0, ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)), len(roh))
        aus = SECItem(0, None, 0)
        assert nss.PK11SDR_Encrypt(ctypes.byref(SECItem(0, None, 0)), ctypes.byref(ein), ctypes.byref(aus), None) == 0
        return base64.b64encode(ctypes.string_at(aus.data, aus.len)).decode()

    logins = [{"id": i + 1, "hostname": e["uri"], "formSubmitURL": e["uri"],
               "encryptedUsername": enc(e["benutzer"]), "encryptedPassword": enc(e["passwort"]),
               "timePasswordChanged": e.get("geaendert_ms"), "timeCreated": e.get("geaendert_ms")}
              for i, e in enumerate(eintraege)]
    with open(os.path.join(ordner, "logins.json"), "w") as f:
        json.dump({"nextId": len(logins) + 1, "logins": logins, "version": 3}, f)
    nss.NSS_Shutdown()


if __name__ == "__main__":
    main()
