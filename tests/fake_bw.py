#!/usr/bin/env python3
"""Nachgebautes `bw` für Tests: `serve --hostname fd+connected://N`, `login`, `config server`.

Passwort des Fake-Tresors: "richtig". Schreibt die Kommandozeile nach $FAKE_BW_ARGV
(zur Prüfung, dass nie ein Passwort darin steht).
"""
import json
import os
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler

if os.environ.get("FAKE_BW_ARGV"):
    with open(os.environ["FAKE_BW_ARGV"], "a") as f:
        f.write(json.dumps(sys.argv[1:]) + "\n")

args = sys.argv[1:]
if args[:1] == ["login"] and "--apikey" in args:
    if (os.environ.get("BW_CLIENTID"), os.environ.get("BW_CLIENTSECRET")) != ("user.x", "geheim"):
        print("client_id or client_secret is incorrect. Try again.", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
if args[:1] == ["login"] and "--method" in args and "--code" not in args:
    print("Code is required.", file=sys.stderr)
    sys.exit(1)
if args[:1] == ["login"]:
    if os.environ.get(args[args.index("--passwordenv") + 1]) != "richtig":
        print("Username or password is incorrect. Try again.", file=sys.stderr)
        sys.exit(1)
    print("SITZUNG123")
    sys.exit(0)
if args[:2] == ["config", "server"]:
    sys.exit(0)
if args[:1] == ["status"]:
    print(json.dumps({"status": os.environ.get("FAKE_BW_CLI_STATUS", "unauthenticated"), "serverUrl": None}))
    sys.exit(0)
if args[:1] == ["logout"]:
    sys.exit(0)
if args[:1] == ["serve"] and os.environ.get("FAKE_BW_ABGEMELDET"):
    print("You are not logged in.", file=sys.stderr)
    sys.exit(1)
if args[:1] != ["serve"]:
    sys.exit(2)

fd = int(args[args.index("--hostname") + 1].split("://")[1])
sock = socket.socket(fileno=fd)
zustand = {"offen": False}
ITEMS = [{"id": "a", "type": 1, "name": "A", "login": {"username": "u", "password": "password",
                                                        "uris": [{"uri": "https://a.example"}]}}]


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _antwort(self, obj, code=200):
        roh = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(roh)))
        self.end_headers()
        self.wfile.write(roh)

    def _koerper(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if self.path == "/status":
            self._antwort({"success": True, "data": {"template": {
                "status": "unlocked" if zustand["offen"] else "locked", "userEmail": "t@example.com"}}})
        elif self.path == "/list/object/items":
            if os.environ.get("FAKE_BW_LANGSAM"):
                time.sleep(float(os.environ["FAKE_BW_LANGSAM"]))
            if not zustand["offen"]:
                return self._antwort({"success": False, "message": "Vault is locked."}, 400)
            self._antwort({"success": True, "data": {"object": "list", "data": ITEMS}})
        else:
            self._antwort({"success": False, "message": "?"}, 404)

    def do_POST(self):
        k = self._koerper()
        if self.path == "/unlock":
            if k.get("password") == "richtig":
                zustand["offen"] = True
                return self._antwort({"success": True, "data": {"raw": "x"}})
            return self._antwort({"success": False, "message": "Invalid master password."}, 400)
        if self.path == "/lock":
            zustand["offen"] = False
            return self._antwort({"success": True, "data": {}})
        if self.path == "/sync":
            return self._antwort({"success": True, "data": {}})
        self._antwort({"success": False, "message": "?"}, 404)


H(sock, ("bw", 0), None)  # bedient die eine Verbindung (Keep-Alive), bis sie zu ist
