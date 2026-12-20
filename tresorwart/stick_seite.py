"""USB-Schlüssel auf der Sperrseite: einrichten, entsperren, beim Abziehen sperren."""

from __future__ import annotations

import time

from gi.repository import Adw, Gio, GLib, Gtk

from tresorwart import stick
from tresorwart.bwclient import BwFehler, falsches_passwort
from tresorwart.einstellungen import ARTEN_LOKAL
from tresorwart.i18n import tr
from tresorwart.stick import StickFehler

ZWECK = "hauptpasswort"
FRIST_S = 6
WEG_S = 3            # so lange muss der Stick fort sein, um ein Sperren von Hand aufzuheben


def fehlertext(f: StickFehler) -> str:
    return {
        "kein_dienst": tr("Kartendienst (pcscd) nicht erreichbar"),
        "kein_stick": tr("Es steckt kein passender USB-Schlüssel"),
        "mehrere": tr("Es stecken mehrere USB-Schlüssel – bitte nur einen"),
        "belegt": tr("Der USB-Schlüssel wird gerade von einem anderen Programm benutzt"),
        "leer": tr("Platz 2 des YubiKey ist leer. Einmal einrichten mit: ykman otp chalresp --generate 2"),
        "beruehren": tr("Platz 2 des YubiKey verlangt eine Berührung und taugt deshalb hier nicht"),
        "unbekannt": tr("Dieser USB-Schlüssel ist für das Konto nicht eingerichtet"),
        "datei": tr("Die Datei mit den USB-Schlüsseln ist beschädigt"),
    }.get(f.art, tr("Der USB-Schlüssel antwortet nicht"))


def einrichten(pfad, passwort: str) -> None:
    """Gesteckten Stick für dieses (gerade bewiesene) Hauptpasswort aufnehmen."""
    ablage = stick.laden(pfad)

    def fragen():
        with stick.Pcsc() as s:
            leser = stick.einziger_stick(s)
            neu = stick.aufnehmen(s, leser, lambda a, c: stick.versiegeln(a, c, passwort, ZWECK))
            stick.ersetzen(ablage, s, leser, neu, lambda a, e: stick.oeffnen(a, e, ZWECK))
    stick.mit_frist(fragen, FRIST_S)
    stick.speichern(pfad, ablage)           # erst hier: nach abgelaufener Frist schreibt niemand mehr


def entsperren(pfad, client) -> None:
    def fragen():
        with stick.Pcsc() as s:
            return stick.aufschliessen(s, stick.laden(pfad), ZWECK)[1]
    ende = time.monotonic() + FRIST_S
    while True:
        try:
            pw = stick.mit_frist(fragen, max(0.5, ende - time.monotonic()))
            break
        except StickFehler as f:
            if f.art not in ("karte", "belegt") or time.monotonic() >= ende - 0.5:
                raise BwFehler(fehlertext(f)) from f
            time.sleep(0.4)
    try:
        client.entsperren(pw)
    except BwFehler as e:
        if falsches_passwort(str(e).lower()) or str(e) == tr("Hauptpasswort oder Schlüsseldatei falsch"):
            raise BwFehler(tr("Das hinterlegte Hauptpasswort passt nicht mehr. Bitte eintippen und den "
                              "USB-Schlüssel dabei neu einrichten.")) from e
        raise


class StickAnbindung:
    def __init__(self, fenster):
        self.f = fenster
        self._waechter: stick.Waechter | None = None
        self.steckt: bool | None = None
        self._scharf = False        # Stick kam gerade dazu: einmal von selbst öffnen
        self._oeffnet = False       # Entsperren per Stick läuft
        self._frisch = False        # beim laufenden Entsperren gerade eingerichtet
        self._per_stick = False     # offen dank Stick: dann muss er auch wirklich stecken
        self._von_hand: set[str] = set()    # Konten, die zuletzt nicht durch Abziehen gesperrt wurden
        self._weg_seit = 0.0
        self._uhr = self._schau = 0
        self._geht = not fenster.demo

        self.schalter = Adw.SwitchRow(
            title=tr("Künftig mit USB-Schlüssel öffnen"), visible=False,
            subtitle=tr("Stecken genügt. Das Hauptpasswort liegt dann verschlüsselt auf diesem Rechner; "
                        "nur der Schlüssel kann es öffnen."))
        self.knopf = Gtk.Button(label=tr("Mit USB-Schlüssel entsperren"), halign=Gtk.Align.CENTER,
                                css_classes=["pill"], visible=False)
        self.knopf.connect("clicked", lambda *_: self.entsperren())
        self.vergessen_zeile = Adw.ButtonRow(title=tr("USB-Schlüssel für dieses Konto vergessen"), visible=False)
        self.vergessen_zeile.connect("activated", lambda *_: self._vergessen_klick())

    @property
    def pfad(self):
        return self.f.profil.stick_datei

    def eingerichtet(self) -> bool:
        return self._geht and self.pfad.exists()

    # ------------------------------------------------------------ Überwachen
    def beobachten(self) -> None:
        """Nach Start, Kontowechsel und Einrichten: Wächter für das jetzige Konto."""
        self.anhalten()
        if not self.eingerichtet():
            return
        pfad = self.pfad
        w = stick.Waechter(lambda s: stick.aufschliessen(s, stick.laden(pfad), ZWECK)[0],
                           lambda steckt: GLib.idle_add(self._gemeldet, w, steckt))
        self._waechter = w
        w.starten()

    def anhalten(self) -> None:
        if self._waechter:
            self._waechter.beenden()
        self._waechter, self.steckt, self._scharf = None, None, False
        if self._uhr:
            GLib.source_remove(self._uhr)
            self._uhr = 0

    def _gemeldet(self, w, steckt: bool) -> bool:
        if w is self._waechter:
            erster, self.steckt = self.steckt is None, steckt
            if steckt:
                if not erster and time.monotonic() - self._weg_seit >= WEG_S:
                    self._von_hand.discard(self.f.profil.name)
                self._scharf = not self.f.bw.entsperrt and self.f.profil.name not in self._von_hand
                self._von_selbst()
            else:
                self._scharf, self._weg_seit = False, time.monotonic()
                if not erster or self._per_stick or self._oeffnet:
                    self._abgezogen()
        return GLib.SOURCE_REMOVE

    def _abgezogen(self) -> None:
        if self.f.bw.entsperrt or self.f.eintraege or self._oeffnet:
            vorher = self.f.profil.name in self._von_hand
            self.f.sperren(tr("USB-Schlüssel abgezogen"))
            if not vorher:
                self._von_hand.discard(self.f.profil.name)

    def _bestaetigen(self) -> None:
        """Per Stick geöffnet: der Wächter sieht frisch nach. Steckt er nicht (mehr), wieder zu."""
        w = self._waechter
        if w and not w.steckt:      # sonst verfolgt er das Abziehen schon lückenlos
            w.neu_pruefen(lambda: GLib.idle_add(self._nachgesehen, w))

    def _nachgesehen(self, w) -> bool:
        if w is self._waechter and not w.steckt and self._per_stick:
            self._abgezogen()
        return GLib.SOURCE_REMOVE

    @staticmethod
    def bildschirm_gesperrt() -> bool | None:
        """None = nicht feststellbar (kein GNOME): dann nie von selbst öffnen."""
        try:
            return Gio.bus_get_sync(Gio.BusType.SESSION).call_sync(
                "org.gnome.ScreenSaver", "/org/gnome/ScreenSaver", "org.gnome.ScreenSaver", "GetActive", None,
                GLib.VariantType("(b)"), Gio.DBusCallFlags.NO_AUTO_START, 1000, None).unpack()[0]
        except GLib.Error:
            return None

    def _von_selbst(self) -> None:
        """Einmal je Einstecken öffnen, aber nie hinter dem Sperrbildschirm."""
        if not (self._scharf and self._bereit()) or self.f.feld_pw.get_text():
            return
        gesperrt = self.bildschirm_gesperrt()
        if gesperrt and not self._uhr:
            self._uhr = GLib.timeout_add(700, self._nochmal)
        if gesperrt is False:
            self.entsperren()

    def _nochmal(self) -> bool:
        self._uhr = 0
        self._von_selbst()
        return GLib.SOURCE_REMOVE

    def _bereit(self) -> bool:
        f = self.f
        return (self.eingerichtet() and f.stapel.get_visible_child_name() == "sperre"
                and f.knopf_entsperren.get_sensitive() and not f._anmeldung_noetig())

    # ------------------------------------------------------------ Sperrseite
    def seite_gezeigt(self) -> None:
        self._oeffnet = self._per_stick = self._frisch = False
        da = self.eingerichtet() and not self.f._anmeldung_noetig()
        self.knopf.set_visible(da)
        self.vergessen_zeile.set_visible(da)
        self.schalter.set_active(False)
        if self._geht and not self._schau:
            self._schau = GLib.timeout_add(1500, self._schalter_nachfuehren)
        self._schalter_nachfuehren()
        self._von_selbst()

    def _passende_art(self) -> bool:
        """Browser-Speicher und Schlüsselbund haben kein eigenes Hauptpasswort."""
        return (self.f._gewaehlte_art() if self.f._anmeldung_noetig() else self.f.profil.art) not in ARTEN_LOKAL

    def _schalter_nachfuehren(self) -> bool:
        """Solange die Sperrseite zu sehen ist: Schalter zeigen, sobald ein Stick steckt."""
        if self.f.stapel.get_visible_child_name() != "sperre":
            self._schau = 0
            return GLib.SOURCE_REMOVE
        self.schalter.set_visible(self._geht and self._passende_art() and stick.usb_gesteckt())
        return GLib.SOURCE_CONTINUE

    def entsperrt(self) -> None:
        self._per_stick = self._oeffnet or self._frisch
        self._scharf = self._oeffnet = self._frisch = False
        self._von_hand.discard(self.f.profil.name)
        if self._per_stick:
            self._bestaetigen()

    def gesperrt(self) -> None:
        """Nach jedem Sperren; nur das Abziehen nimmt den Merker gleich wieder zurück."""
        self._von_hand.add(self.f.profil.name)

    def entsperren(self) -> None:
        if not self._bereit():
            return
        self._scharf, self._oeffnet = False, True
        pfad, client = self.pfad, self.f.bw
        self.f._entsperren_start(lambda: entsperren(pfad, client))

    # ------------------------------------------------------------ Einrichten und Vergessen
    def einpacken(self, arbeit, passwort: str):
        """Ist der Schalter an: nach dem gelungenen Entsperren (Passwort stimmt also) den Stick aufnehmen."""
        if not (self.schalter.get_visible() and self.schalter.get_active() and passwort
                and self._passende_art()):
            return arbeit
        pfad = self.pfad

        def beides():
            arbeit()
            geklappt = False
            try:
                einrichten(pfad, passwort)
                geklappt = True
                text = tr("USB-Schlüssel eingerichtet. Den Ersatz beim nächsten Entsperren genauso aufnehmen.")
            except StickFehler as f:
                text = tr("USB-Schlüssel nicht eingerichtet: {grund}").format(grund=fehlertext(f))
            except Exception:  # noqa: BLE001 – das Entsperren ist gelungen und darf hieran nicht scheitern
                text = tr("USB-Schlüssel nicht eingerichtet: {grund}").format(grund=tr("Unerwarteter Fehler"))
            GLib.idle_add(self._eingerichtet, pfad, text, geklappt)
        return beides

    def _eingerichtet(self, pfad, text: str, geklappt: bool) -> bool:
        """Läuft vor fenster._entsperrt(): deshalb nur vormerken, dass der Stick jetzt stecken muss."""
        self.f._toast(text)
        if geklappt and pfad == self.pfad:
            self.beobachten()
            self._frisch = self.f.bw.entsperrt         # gleich wieder abgezogen: auch dann sperren
        return GLib.SOURCE_REMOVE

    def vergessen(self) -> None:
        self.anhalten()
        pfad = self.pfad
        pfad.unlink(missing_ok=True)
        self.f._bw(lambda: pfad.unlink(missing_ok=True))     # falls gerade noch ein Einrichten läuft

    def _vergessen_klick(self) -> None:
        self.vergessen()
        self.f._sperr_seite_zeigen()
        self.f._toast(tr("USB-Schlüssel vergessen. Entsperrt wird wieder nur mit dem Hauptpasswort."))
