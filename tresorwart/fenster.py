"""Hauptfenster: Entsperren, Liste mit Ampel, Details mit Aktionen."""

from __future__ import annotations

import functools
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

from gi.repository import Adw, Gdk, GLib, Gtk

from tresorwart import modell, passwort, pruefung, staerke
from tresorwart.abgleich_seite import SEITENTITEL, AbgleichSeite
from tresorwart.autosperre import AutoSperre
from pathlib import Path

from tresorwart.bwclient import BwClient, BwCodeNoetig, BwFehler, BwFehlt, falsches_passwort
from tresorwart import abgleich, fremdquellen, keepass, lokaler_tresor, ordner
from tresorwart.einstellungen import (ANBIETER, ANMELDEWEG_METHODE, ANMELDEWEGE, ART_BITWARDEN, ART_FIREFOX, ART_KEEPASS,
                                      ART_SCHLUESSELBUND, ARTEN_LOKAL, Profil, alle_profile,
                                      neuer_name, server_name, zuletzt_merken)
from tresorwart.fortschritt import Fortschritt
from tresorwart.hibp import HibpPruefer
from tresorwart.i18n import ntr, tr, zahl
from tresorwart.zeilen import textzeile, toast_text
from tresorwart.stick_seite import StickAnbindung
from tresorwart.modell import GELB, GRAU, GRUEN, INFO, ROT, Eintrag
from tresorwart.verzeichnis import Verzeichnis
from tresorwart.zwischenablage import LOESCHEN_NACH_S, GeheimeAblage

CSS = b"""
.ampel { min-width: 12px; min-height: 12px; border-radius: 999px; }
.ampel-rot { background: #e01b24; }
.ampel-gelb { background: #e5a50a; }
.ampel-gruen { background: #2ec27e; }
.ampel-grau, .ampel-info { background: #9a9996; }
.zahl { font-size: 2.2em; font-weight: 800; }
"""

AMPEL_NAME = {ROT: tr("Handlungsbedarf"), GELB: tr("Prüfen"), GRUEN: tr("In Ordnung"), GRAU: tr("Ohne Passwort"),
              INFO: tr("Hinweis")}
# Übersetzer: Filter in der Liste, zeigt alle Einträge
FILTER = [("alle", tr("Alle")), (ROT, tr("Handlungsbedarf")), (GELB, tr("Prüfen")), (GRUEN, tr("In Ordnung")),
          ("verbesserung", tr("2FA / Passkey möglich")), ("dublette", tr("Doppelte Einträge")),
          ("leck", tr("In Datenlecks")), ("mehrfach", tr("Mehrfach genutzt")), ("schwach", tr("Schwach")),
          ("2fa", tr("2FA möglich")), ("alt", tr("Lange nicht geändert")), ("http", tr("Unverschlüsselt")),
          ("passkey", tr("Passkey möglich"))]
# Filter, die genau einer Befund-Art entsprechen (Klick in „Was ist zu tun?“ landet hier)
# EN: filters matching exactly one finding type (a click in "What to do?" lands here)
BEFUND_FILTER = {"dublette", "leck", "mehrfach", "schwach", "2fa", "alt", "http", "passkey"}
# Übersetzer: Wichtigkeit eines Kontos
WICHTIG_TEXT = {3: tr("sehr wichtig"), 2: tr("wichtig"), 1: tr("normal")}
ANDERE_SPEICHER = SEITENTITEL            # Titel der Abgleich-Seite – dieselbe Übersetzung wie dort


def punkt(stufe: str, groesse: int = 12) -> Gtk.Widget:
    w = Gtk.Box(valign=Gtk.Align.CENTER, halign=Gtk.Align.CENTER, width_request=groesse, height_request=groesse)
    w.add_css_class("ampel")
    w.add_css_class(f"ampel-{stufe}")
    w.set_tooltip_text(AMPEL_NAME.get(stufe, ""))
    w.update_property([Gtk.AccessibleProperty.LABEL], [AMPEL_NAME.get(stufe, "")])
    return w


ZEILEN_SOFORT = 60


def felder_leeren(w: Gtk.Widget):
    """Alle Texteingaben unterhalb von w leeren (Passwörter, Notizen)."""
    if isinstance(w, Gtk.TextView):
        w.get_buffer().set_text("")
    elif isinstance(w, Gtk.Editable) and w.get_editable():
        w.set_text("")
        return
    kind = w.get_first_child()
    while kind is not None:
        felder_leeren(kind)
        kind = kind.get_next_sibling()


def _einmal(fn, wert):
    fn(wert)
    return GLib.SOURCE_REMOVE


def im_hintergrund(arbeit, fertig=None, fehler=None):
    """arbeit() läuft im Thread; fertig(ergebnis)/fehler(exc) danach im GTK-Hauptthread."""
    def lauf():
        try:
            erg = arbeit()
        except Exception as exc:  # noqa: BLE001 – Fehler wird angezeigt, nicht protokolliert
            if not isinstance(exc, BwFehler):
                # Unerwartet: nur Art + Codestelle ins Terminal, nie den Fehlertext (kann Tresordaten enthalten)
                # EN: unexpected: only type + code location to the terminal, never the message (may hold vault data)
                print("Tresorwart:", modell.fehlerort(exc), file=sys.stderr)
            if fehler:
                GLib.idle_add(_einmal, fehler, exc)
            return
        if fertig:
            GLib.idle_add(_einmal, fertig, erg)
    threading.Thread(target=lauf, daemon=True).start()


class Fenster(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, profil: Profil, demo: bool = False, wechseln: bool = False):
        super().__init__(application=app, title="Tresorwart", default_width=1000, default_height=700)
        self.profil = profil
        self.demo = demo
        self.wechseln = wechseln and not demo     # Kontowechsel im Fenster (nicht bei --profil/--demo)
        self.bw = self._client_fuer(profil)
        self.hibp = HibpPruefer()
        self.verz = Verzeichnis()
        self.staerke_fn, self.zxcvbn_da = staerke.bewerter()
        self._staerke_cache: dict[str, int] = {}
        self._ohne_koepfe = False
        self.eintraege: list[Eintrag] = []
        self._seiten = pruefung.seiten_anzahl([])
        self._dubl_gruppen: list = []             # Konto-Gruppen doppelter Einträge (jüngster zuerst)
        self._gruppe_von: dict = {}      # Eintrags-ID → (Gruppennummer, Gruppe) der Dubletten
        self._auf_uebersicht = True      # rechts steht die Übersicht (kein Zurück-Knopf nötig)
        self._uebersprungen = 0          # Einträge, die sich beim letzten Lesen nicht umwandeln ließen
        self.lecks: dict[str, int | None] | None = None
        self.lauf = 0                 # erhöht sich bei jedem Sperren -> alte Ergebnisse verwerfen
        self.status_bw: dict = {}
        self.ausgewaehlt: str | None = None
        self.leck_status = ""
        self._zeilen: dict[str, Adw.ActionRow] = {}
        self._rang: dict[str, int] = {}
        self._offen: list[Eintrag] = []           # Einträge, deren Zeile noch fehlt (siehe _nachbauen)
        self._nachbau = 0                         # GLib-Quelle dazu, 0 = keine
        self._bw_reihe = ThreadPoolExecutor(max_workers=1, thread_name_prefix="bw")
        self.abgleich = AbgleichSeite(self)
        self.stick = StickAnbindung(self)

        prov = Gtk.CssProvider()
        prov.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), prov,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

        self.ablage = GeheimeAblage(self.get_display())
        self.autosperre = AutoSperre(self._auto_gesperrt, profil.leerlauf_minuten, profil.app_leerlauf_minuten)

        self.toasts = Adw.ToastOverlay()
        self.stapel = Adw.ViewStack()
        self.toasts.set_child(self.stapel)
        self.set_content(self.toasts)

        self.stapel.add_named(self._seite_laden(), "laden")
        self.stapel.add_named(self._seite_fehlt(), "fehlt")
        self.stapel.add_named(self._seite_sperre(), "sperre")
        self.stapel.add_named(self._seite_liste(), "liste")
        self.stapel.set_visible_child_name("laden")

        aktiv = Gtk.EventControllerLegacy(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        aktiv.connect("event", self._aktivitaet)
        self.add_controller(aktiv)
        self.connect("close-request", self._schliessen)

        self._formular_laden()
        self._titel_setzen()
        self._bw_vorbereiten()
        self.stick.beobachten()
        im_hintergrund(lambda: Verzeichnis.laden(Profil.cache_verzeichnis()), self._verzeichnis_da, lambda _e: None)

    # ------------------------------------------------------------------ Seiten
    def _kopf(self, titel: str, untertitel: str = "") -> Adw.HeaderBar:
        kopf = Adw.HeaderBar()
        kopf.set_title_widget(Adw.WindowTitle(title=titel, subtitle=untertitel))
        return kopf

    def _menue_knopf(self) -> Gtk.MenuButton:
        from gi.repository import Gio
        m = Gio.Menu()
        m.append(tr("Neu prüfen"), "win.neu")
        m.append(tr("Über Tresorwart"), "app.ueber")
        return Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=m, tooltip_text=tr("Menü"))

    def _seite_laden(self) -> Gtk.Widget:
        tv = Adw.ToolbarView()
        tv.add_top_bar(self._kopf("Tresorwart"))
        sp = Adw.StatusPage(title=tr("Starte …"), paintable=None)
        sp.set_child(Adw.Spinner(width_request=32, height_request=32, halign=Gtk.Align.CENTER))
        tv.set_content(sp)
        return tv

    def _seite_fehlt(self) -> Gtk.Widget:
        tv = Adw.ToolbarView()
        tv.add_top_bar(self._kopf("Tresorwart"))
        self.fehlt_seite = Adw.StatusPage(icon_name="dialog-warning-symbolic", title=tr("Bitwarden-CLI fehlt"),
                                          description=tr("Tresorwart braucht die offizielle Bitwarden-CLI »bw«.\n"
                                                         "Installieren mit:  sudo pacman -S bitwarden-cli"))
        knopf = Gtk.Button(label=tr("Nochmal versuchen"), halign=Gtk.Align.CENTER, css_classes=["pill"])
        knopf.connect("clicked", lambda *_: self._bw_vorbereiten())
        self.fehlt_seite.set_child(knopf)
        tv.set_content(self.fehlt_seite)
        return tv

    def _seite_sperre(self) -> Gtk.Widget:
        tv = Adw.ToolbarView()
        kopf = Adw.HeaderBar()
        self.titel_sperre = Adw.WindowTitle(title="Tresorwart")
        kopf.set_title_widget(self.titel_sperre)
        self.konten_pop = Gtk.Popover()
        self.konten_pop.connect("show", lambda *_: self._konten_fuellen())
        self.konten_knopf = Gtk.MenuButton(icon_name="system-users-symbolic", tooltip_text=tr("Konten"),
                                           popover=self.konten_pop, visible=self.wechseln)
        kopf.pack_start(self.konten_knopf)
        kopf.pack_end(self._menue_knopf())
        tv.add_top_bar(kopf)

        self.sperr_status = Adw.StatusPage(icon_name="changes-prevent-symbolic", title=tr("Tresor gesperrt"))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)

        # Einrichtung – nur solange das Konto nicht angemeldet ist
        self.gruppe_einrichten = Adw.PreferencesGroup()
        self.feld_anbieter = Adw.ComboRow(title=tr("Anbieter"), subtitle=tr("Vaultwarden: „{anbieter}“").format(anbieter=tr("Eigener Server")), model=Gtk.StringList.new([n for n, _, _ in ANBIETER]))
        self.feld_server = Adw.EntryRow(title=tr("Server-Adresse"), text="https://", input_purpose=Gtk.InputPurpose.URL)
        self.feld_weg = Adw.ComboRow(title=tr("Anmeldung"), subtitle=tr("zweiter Faktor, falls eingerichtet"), model=Gtk.StringList.new([t for _, t, _ in ANMELDEWEGE]))
        self.feld_email = Adw.EntryRow(title=tr("E-Mail"), input_purpose=Gtk.InputPurpose.EMAIL)
        self.feld_datei = Adw.EntryRow(title=tr("KeePass-Datei (.kdbx)"))
        self.feld_schluessel = Adw.EntryRow(title=tr("Schlüsseldatei (optional)"))
        for feld, titel in ((self.feld_datei, tr("KeePass-Datei wählen")),
                            (self.feld_schluessel, tr("Schlüsseldatei wählen"))):
            k = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                           tooltip_text=titel)
            k.connect("clicked", lambda _k, f=feld, t=titel: self._datei_waehlen(f, t))
            feld.add_suffix(k)
        self.feld_profil = Adw.ComboRow(title=tr("Profil"), model=Gtk.StringList.new([]))
        self._lokal_quellen: list[fremdquellen.Quelle] = []
        self.feld_client_id = Adw.EntryRow(title=tr("API-Schlüssel: client_id"))
        self.feld_client_secret = Adw.PasswordEntryRow(title=tr("API-Schlüssel: client_secret"))
        self.erweitert = Adw.ExpanderRow(title=tr("Erweitert"))
        self.feld_name = Adw.EntryRow(title=tr("Name des Kontos (optional)"))
        self.feld_ca = Adw.EntryRow(title=tr("Eigene Zertifizierungsstelle (Datei, optional)"))
        ca_knopf = Gtk.Button(icon_name="document-open-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                              tooltip_text=tr("Datei wählen"))
        ca_knopf.connect("clicked", lambda *_: self._datei_waehlen(self.feld_ca, tr("Zertifizierungsstelle wählen (PEM)")))
        self.feld_ca.add_suffix(ca_knopf)
        self.erweitert.add_row(self.feld_name)
        self.erweitert.add_row(self.feld_ca)
        for f in (self.feld_anbieter, self.feld_server, self.feld_datei, self.feld_schluessel, self.feld_profil,
                  self.feld_weg, self.feld_email, self.feld_client_id, self.feld_client_secret, self.erweitert):
            self.gruppe_einrichten.add(f)
        self.feld_anbieter.connect("notify::selected", lambda *_: (self._lokal_profile_fuellen(),
                                                                   self._formular_anpassen()))
        self.feld_weg.connect("notify::selected", lambda *_: self._formular_anpassen())
        box.append(self.gruppe_einrichten)

        gruppe = Adw.PreferencesGroup()
        self.feld_pw = Adw.PasswordEntryRow(title=tr("Hauptpasswort"))
        self.feld_code = Adw.EntryRow(title=tr("2FA-Code"))
        gruppe.add(self.feld_pw)
        gruppe.add(self.feld_code)
        gruppe.add(self.stick.schalter)
        box.append(gruppe)
        for f in (self.feld_server, self.feld_datei, self.feld_email, self.feld_client_id, self.feld_client_secret,
                  self.feld_pw, self.feld_code):
            f.connect("entry-activated", lambda *_: self._entsperren_klick())
        self.hinweis = Gtk.Label(wrap=True, xalign=0, css_classes=["caption", "dim-label"], visible=False)
        box.append(self.hinweis)

        self.knopf_entsperren = Gtk.Button(label=tr("Entsperren"), halign=Gtk.Align.CENTER,
                                           css_classes=["pill", "suggested-action"])
        self.knopf_entsperren.connect("clicked", lambda *_: self._entsperren_klick())
        box.append(self.knopf_entsperren)
        box.append(self.stick.knopf)
        self.sperr_dreher = Adw.Spinner(visible=False, halign=Gtk.Align.CENTER)
        box.append(self.sperr_dreher)
        self.sperr_fehler = Gtk.Label(wrap=True, css_classes=["error"], visible=False, justify=Gtk.Justification.CENTER)
        box.append(self.sperr_fehler)

        # Womit ist dieses Konto verbunden? Immer sichtbar, solange angemeldet.
        self.verbindung = Adw.PreferencesGroup(title=tr("Verbindung"))
        self.zeile_server = textzeile(Adw.ActionRow, title=tr("Server"), css_classes=["property"])
        self.zeile_konto = textzeile(Adw.ActionRow, title=tr("Konto"), css_classes=["property"])
        self.knopf_abmelden = abmelden = Gtk.Button(label=tr("Abmelden"), valign=Gtk.Align.CENTER, css_classes=["flat"],
                                                    tooltip_text=tr("Neu anmelden, z. B. mit anderem Server"))
        abmelden.connect("clicked", lambda *_: self._abmelden_fragen())
        self.zeile_konto.add_suffix(abmelden)
        self.verbindung.add(self.zeile_server)
        self.verbindung.add(self.zeile_konto)
        box.append(self.verbindung)

        self.gruppe_entfernen = Adw.PreferencesGroup()
        self.knopf_entfernen = Adw.ButtonRow(title=tr("Konto aus Tresorwart entfernen"), css_classes=["destructive-action"])
        self.knopf_entfernen.connect("activated", lambda *_: self._entfernen_fragen())
        self.gruppe_entfernen.add(self.stick.vergessen_zeile)
        self.gruppe_entfernen.add(self.knopf_entfernen)
        # übrig gebliebene lokale Kopie eines früheren Bitwarden-Kontos (nach „Behalten“)
        self._bw_kopie_laeuft = False
        self.knopf_bw_kopie = Adw.ButtonRow(title=tr("Lokale Bitwarden-Kopie löschen"))
        self.knopf_bw_kopie.connect("activated", lambda *_: self._bw_reste_fragen(self.profil, ""))
        self.gruppe_entfernen.add(self.knopf_bw_kopie)
        box.append(self.gruppe_entfernen)

        self.sperr_status.set_child(Adw.Clamp(maximum_size=440, child=box))
        tv.set_content(self.sperr_status)
        return tv

    def _seite_liste(self) -> Gtk.Widget:
        # Seitenleiste
        seite_tv = Adw.ToolbarView()
        kopf = Adw.HeaderBar()
        self.titel_liste = Adw.WindowTitle(title="Tresorwart")
        kopf.set_title_widget(self.titel_liste)
        sperr = Gtk.Button(icon_name="changes-prevent-symbolic", tooltip_text=tr("Jetzt sperren"))
        sperr.connect("clicked", lambda *_: self.sperren(tr("Von Hand gesperrt")))
        kopf.pack_start(sperr)
        kopf.pack_end(self._menue_knopf())
        fremd = Gtk.Button(icon_name="edit-find-replace-symbolic",
                           tooltip_text=tr("Andere Speicher abgleichen (Browser, Schlüsselbund)"))
        fremd.connect("clicked", lambda *_: self.abgleich.zeigen())
        kopf.pack_end(fremd)
        seite_tv.add_top_bar(kopf)

        such = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_start=12, margin_end=12,
                       margin_bottom=6)
        self.suche = Gtk.SearchEntry(placeholder_text=tr("Suchen"))
        self.suche.connect("search-changed", lambda *_: self._suche_geaendert())
        self.filter = Gtk.DropDown.new_from_strings([t for _, t in FILTER])
        self.filter.connect("notify::selected", lambda *_: self._filter_geaendert())
        such.append(self.suche)
        zeile = Gtk.Box(spacing=6, homogeneous=True)
        zeile.append(self.filter)
        arten = [k for k, _ in pruefung.SORTIERUNGEN]
        self.sortierung = Gtk.DropDown.new_from_strings([t for _, t in pruefung.SORTIERUNGEN])
        self.sortierung.set_tooltip_text(tr("Sortierung"))
        self.sortierung.set_selected(arten.index(self.profil.sortierung) if self.profil.sortierung in arten else 0)
        self.sortierung.connect("notify::selected", lambda *_: self._sortierung_geaendert())
        zeile.append(self.sortierung)
        such.append(zeile)
        seite_tv.add_top_bar(such)

        self.liste = Gtk.ListBox(css_classes=["navigation-sidebar"], selection_mode=Gtk.SelectionMode.SINGLE)
        self.liste.set_filter_func(self._filtern)
        self.liste.set_sort_func(self._sortieren)
        self.liste.set_header_func(self._kopfzeile)
        self.liste.set_placeholder(Gtk.Label(label=tr("Nichts gefunden"), margin_top=24, css_classes=["dim-label"]))
        self.liste.connect("row-selected", self._zeile_gewaehlt)
        seite_tv.set_content(Gtk.ScrolledWindow(child=self.liste, hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True))
        self.fuss = Gtk.Label(xalign=0, wrap=True, margin_start=12, margin_end=12, margin_top=6, margin_bottom=6,
                              css_classes=["caption", "dim-label"])
        seite_tv.add_bottom_bar(self.fuss)
        seite = Adw.NavigationPage(title=tr("Einträge"), child=seite_tv)

        # Inhalt
        inhalt_tv = Adw.ToolbarView()
        self.inhalt_titel = Adw.WindowTitle(title=tr("Übersicht"))
        ik = Adw.HeaderBar()
        ik.set_title_widget(self.inhalt_titel)
        # Zurück zur Übersicht im breiten Fenster (im schmalen bringt libadwaita den eigenen Zurück-Knopf)
        # EN: back to the overview in the wide window (in the narrow one libadwaita shows its own back button)
        self.knopf_zurueck = Gtk.Button(icon_name="go-previous-symbolic", tooltip_text=tr("Zur Übersicht (Esc)"),
                                        visible=False)
        self.knopf_zurueck.connect("clicked", lambda *_: self._zur_uebersicht())
        ik.pack_start(self.knopf_zurueck)
        inhalt_tv.add_top_bar(ik)
        esc = Gtk.EventControllerKey()
        # nicht aus Textfeldern heraus (z. B. Hauptpasswort eines Nebenspeichers – das Getippte ginge verloren)
        # EN: not from text fields (e.g. a secondary store's master password – the typed text would be lost)
        esc.connect("key-pressed", lambda _c, taste, _code, _mod: self._zur_uebersicht()
                    if taste == Gdk.KEY_Escape and self.knopf_zurueck.get_visible()
                    and not isinstance(self.get_focus(), Gtk.Editable) else False)
        inhalt_tv.add_controller(esc)
        self.inhalt_scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        inhalt_tv.set_content(self.inhalt_scroll)
        self.inhalt = Adw.NavigationPage(title=tr("Übersicht"), child=inhalt_tv)

        self.split = Adw.NavigationSplitView(sidebar=seite, content=self.inhalt, min_sidebar_width=300,
                                             max_sidebar_width=380, sidebar_width_fraction=0.36)
        bp = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 640sp"))
        bp.add_setter(self.split, "collapsed", True)
        self.add_breakpoint(bp)
        self.split.connect("notify::collapsed", lambda *_: self._zurueck_setzen())

        from gi.repository import Gio
        neu = Gio.SimpleAction(name="neu")
        neu.connect("activate", lambda *_: self._neu_pruefen())
        self.add_action(neu)
        self.fortschritt = Fortschritt()
        ganz = Adw.ToolbarView(content=self.split, bottom_bar_style=Adw.ToolbarStyle.RAISED)
        ganz.add_bottom_bar(self.fortschritt)
        return ganz

    # ------------------------------------------------------------- bw / Sperre
    def _bw(self, arbeit, fertig=None, fehler=None):
        """bw-Aufrufe der Reihe nach in einem eigenen Thread (Entsperren/Lesen nie durcheinander)."""
        def lauf():
            try:
                erg = arbeit()
            except Exception as exc:  # noqa: BLE001 – wird angezeigt, nicht protokolliert
                if not isinstance(exc, BwFehler):
                    print("Tresorwart:", modell.fehlerort(exc), file=sys.stderr)   # nur Art + Codestelle
                GLib.idle_add(_einmal, danach, (fehler, exc))
                return
            GLib.idle_add(_einmal, danach, (fertig, erg))

        def danach(x):
            rueckruf, wert = x
            if rueckruf:
                rueckruf(wert)
            self.ausfall_pruefen()
        self._bw_reihe.submit(lauf)

    def ausfall_pruefen(self, zusatz: str = "") -> bool:
        """Der Tresor-Client hat sich selbst beendet (z. B. keine Antwort von bw), das Fenster zeigt aber noch
        Einträge: sperren und es sagen, statt mit altem Stand offen zu bleiben.
        EN: the vault client died while entries are still shown: lock and say so."""
        if self.bw.entsperrt or not self.eintraege or self.demo:
            return False
        self.sperren(" ".join(t for t in (tr("Verbindung zum Tresor verloren – zur Sicherheit gesperrt."), zusatz) if t))
        return True

    def _bw_vorbereiten(self):
        """bw serve schon beim Start hochfahren – dann ist es bereit, wenn das Passwort getippt ist."""
        self.stapel.set_visible_child_name("laden")
        self._bw(self.bw.status, self._status_da, self._status_fehler)

    def _status_fehler(self, e: Exception):
        if isinstance(e, BwFehlt):
            if not self.profil.gespeichert() and self.wechseln:
                self.status_bw = {"status": "unauthenticated"}
                self._sperr_seite_zeigen(fehler=tr("Für Bitwarden/Vaultwarden fehlt die Bitwarden-CLI »bw« "
                                                   "(sudo pacman -S bitwarden-cli). KeePass-Dateien gehen ohne."))
                return
            self.stapel.set_visible_child_name("fehlt")
            return
        self._sperr_seite_zeigen(fehler=str(e) if isinstance(e, BwFehler) else tr("bw startet nicht"))

    def _status_da(self, status: dict):
        self.status_bw = status or {}
        if self.status_bw.get("status") == "unlocked":
            # sollte bei frischem bw serve nicht vorkommen – sicherheitshalber sperren
            self.status_bw["status"] = "locked"
            self.bw.sperren()
            self._bw(self.bw.starten)
        self._sperr_seite_zeigen()

    def _anmeldung_noetig(self) -> bool:
        return self.status_bw.get("status") == "unauthenticated"

    # ------------------------------------------------------------ Konten
    def _client_fuer(self, profil: Profil):
        if self.demo:
            from tresorwart.demo import DemoClient
            return DemoClient()
        if profil.art == ART_KEEPASS:
            return keepass.KeePassClient(profil.datei, profil.schluesseldatei or None)
        if profil.art in ARTEN_LOKAL:
            return lokaler_tresor.LokalClient.aus_profil(profil)
        return BwClient(profil.bw_verzeichnis, ca_datei=profil.ca_datei or None)

    def _titel_setzen(self):
        titel = tr("Demo") if self.demo else self.profil.titel
        unter = tr("erfundene Einträge") if self.demo else self.profil.untertitel
        for w in (self.titel_sperre, self.titel_liste):
            w.set_title(titel)
            w.set_subtitle(unter)

    def _formular_laden(self):
        """Einrichtungsformular mit den (nicht geheimen) Angaben des Kontos vorbelegen."""
        p = self.profil
        idx = self._anbieter_index() if p.server else 0
        for i, (_, url, _art) in enumerate(ANBIETER):
            if url and p.server.rstrip("/") == url:
                idx = i
        if p.art == ART_KEEPASS or p.art in ARTEN_LOKAL:
            idx = [a for _, _, a in ANBIETER].index(p.art)
        self.feld_anbieter.set_selected(idx)
        self._lokal_profile_fuellen()
        for i, q in enumerate(self._lokal_quellen):
            if p.art in ARTEN_LOKAL and p.datei and q.pfad == p.datei:
                self.feld_profil.set_selected(i)
        self.feld_server.set_text(p.server if p.server and not self._ist_keepass() and
                                  ANBIETER[idx][1] is None else "https://")
        self.feld_datei.set_text(p.datei)
        self.feld_schluessel.set_text(p.schluesseldatei)
        wege = [k for k, _, _ in ANMELDEWEGE]
        self.feld_weg.set_selected(wege.index(p.anmeldeweg) if p.anmeldeweg in wege else 0)
        self.feld_email.set_text(p.email)
        self.feld_name.set_text(p.anzeige)
        self.feld_ca.set_text(p.ca_datei)
        self.erweitert.set_expanded(bool(p.ca_datei or p.anzeige))
        for f in (self.feld_pw, self.feld_code, self.feld_client_id, self.feld_client_secret):
            f.set_text("")
        self._formular_anpassen()

    @staticmethod
    def _anbieter_index() -> int:
        return next(i for i, (_, url, art) in enumerate(ANBIETER) if url is None and art == ART_BITWARDEN)

    def _ist_keepass_konto(self) -> bool:
        return isinstance(self.bw, keepass.KeePassClient)

    def _ist_keepass(self) -> bool:
        return ANBIETER[self.feld_anbieter.get_selected()][2] == ART_KEEPASS

    def _gewaehlte_art(self) -> str:
        return ANBIETER[self.feld_anbieter.get_selected()][2]

    def _lokale_art(self) -> str | None:
        """Browser/Schlüsselbund: beim Einrichten die gewählte Art, sonst die des Kontos."""
        art = self._gewaehlte_art() if self._anmeldung_noetig() else self.profil.art
        return art if art in ARTEN_LOKAL else None

    def _lokal_profile_fuellen(self):
        art = self._gewaehlte_art()
        if art not in ARTEN_LOKAL or art == ART_SCHLUESSELBUND:
            self._lokal_quellen = []
        else:
            try:
                self._lokal_quellen = [q for q in fremdquellen.finden() if q.art == art]
            except OSError:
                self._lokal_quellen = []
        namen = [f"{q.name} – {q.pfad}" for q in self._lokal_quellen] or [tr("(kein Profil mit Passwörtern gefunden)")]
        self.feld_profil.set_model(Gtk.StringList.new(namen))

    def _weg(self) -> str:
        return ANMELDEWEGE[self.feld_weg.get_selected()][0]

    def _formular_anpassen(self):
        neu = self._anmeldung_noetig()
        lokal = self._lokale_art()
        kp = self._ist_keepass() or (neu and lokal is not None)   # lokal: wie KeePass keine Server-Felder
        eigen = ANBIETER[self.feld_anbieter.get_selected()][1] is None and not kp
        weg = self._weg()
        api = weg == "apikey" and not kp
        self.feld_profil.set_visible(neu and lokal in (ART_FIREFOX, "chromium"))
        self.feld_pw.set_visible(lokal is None or lokal == ART_FIREFOX)
        self.feld_pw.set_title(tr("Firefox-Hauptpasswort (leer lassen, falls keins)") if lokal == ART_FIREFOX
                               else tr("Hauptpasswort"))
        self.feld_server.set_visible(eigen)
        self.feld_datei.set_visible(kp and not lokal)
        self.feld_schluessel.set_visible(kp and not lokal)
        self.feld_weg.set_visible(not kp)
        self.feld_ca.set_visible(not kp)
        self.feld_email.set_visible(not api and not kp)
        self.feld_client_id.set_visible(api)
        self.feld_client_secret.set_visible(api)
        self.feld_code.set_visible(neu and not kp and weg in ("app", "email", "yubikey"))
        self.feld_code.set_title({"app": tr("Code aus der Authenticator-App"),
                                  "email": tr("Code aus der E-Mail (leer = Code anfordern)"),
                                  "yubikey": tr("YubiKey: Feld wählen, Taste berühren")}.get(weg, tr("2FA-Code")))
        self.feld_code.set_input_purpose(Gtk.InputPurpose.FREE_FORM if weg == "yubikey" else Gtk.InputPurpose.DIGITS)
        hinweis = ""
        if lokal:
            hinweis = (tr("Tresorwart liest das Profil; geschrieben wird nur nach Bestätigung und nur bei "
                          "geschlossenem Browser.") if lokal != ART_SCHLUESSELBUND else
                       tr("Tresorwart liest die Passwörter im Schlüsselbund; angelegt werden nur "
                          "Web-Formular-Passwörter.")) + " "
            if lokal != ART_FIREFOX:
                hinweis += tr("Ohne eigenes Passwort: geschützt nur durch die Anmeldung am Rechner und die "
                              "Sperre von Tresorwart.")
        elif neu and kp:
            hinweis = (tr("Tresorwart liest die Datei nur. Dateien mit YubiKey-Challenge-Response gehen noch nicht.")
                       if keepass.verfuegbar() else keepass.INSTALLIEREN)
        elif neu and api:
            hinweis = tr("Den API-Schlüssel gibt es im Web-Tresor unter Einstellungen → Sicherheit → Schlüssel. "
                         "Er ersetzt nur die Anmeldung – entsperrt wird weiter mit dem Hauptpasswort.")
        elif neu and weg == "passwort" and not kp:
            hinweis = tr("Zweiter Faktor nur per Passkey oder Sicherheitsschlüssel (FIDO2)? Den kann die "
                         "Bitwarden-CLI nicht abfragen – dann „API-Schlüssel“ wählen.")
        self.hinweis.set_label(hinweis)
        self.hinweis.set_visible(bool(hinweis))

    def _konten_fuellen(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=6, margin_bottom=6,
                      margin_start=6, margin_end=6, width_request=300)
        lb = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        konten = alle_profile()
        if all(k.name != self.profil.name for k in konten):
            konten.insert(0, self.profil)
        for k in konten:
            z = textzeile(Adw.ActionRow, title=k.titel, subtitle=k.untertitel, activatable=True)
            if k.name == self.profil.name:
                z.add_suffix(Gtk.Image(icon_name="object-select-symbolic"))
            z.connect("activated", lambda _z, n=k.name: (self.konten_pop.popdown(), self._konto_wechseln(n)))
            lb.append(z)
        box.append(lb)
        neu = Gtk.Button(label=tr("Konto hinzufügen …"), css_classes=["flat"])
        neu.connect("clicked", lambda *_: (self.konten_pop.popdown(), self._konto_wechseln(neuer_name())))
        box.append(neu)
        self.konten_pop.set_child(box)

    def _konto_wechseln(self, name: str, alt_entfernt: bool = False):
        if name == self.profil.name and not alt_entfernt:
            return
        if self.bw.entsperrt or self.eintraege:
            self.sperren()
        self.lauf += 1
        alt_bw, alt_profil = self.bw, self.profil
        nie_angemeldet = (not alt_profil.gespeichert()
                          and self.status_bw.get("status") in (None, "unauthenticated"))
        self.profil = Profil.laden(name)
        self.bw = self._client_fuer(self.profil)
        self.autosperre.anhalten()
        self.autosperre = AutoSperre(self._auto_gesperrt, self.profil.leerlauf_minuten,
                                     self.profil.app_leerlauf_minuten)
        self.status_bw = {}
        self.sperr_fehler.set_visible(False)
        self.abgleich.verwerfen()
        arten = [k for k, _ in pruefung.SORTIERUNGEN]
        self.sortierung.set_selected(arten.index(self.profil.sortierung) if self.profil.sortierung in arten else 0)

        def alt_weg():
            alt_bw.beenden()
            if nie_angemeldet and not alt_entfernt:
                alt_profil.entfernen()     # nur angefangen, nie angemeldet: keine Reste liegen lassen
        self._bw(alt_weg)
        if self.profil.gespeichert() and self.wechseln:
            zuletzt_merken(name)
        self._formular_laden()
        self._titel_setzen()
        self._bw_vorbereiten()
        self.stick.beobachten()

    def _datei_waehlen(self, feld: Adw.EntryRow, titel: str):
        d = Gtk.FileDialog(title=titel)

        def fertig(dlg, erg):
            try:
                f = dlg.open_finish(erg)
            except GLib.Error:
                return
            if f and f.get_path():
                feld.set_text(f.get_path())
        d.open(self, None, fertig)

    def _entfernen_fragen(self):
        zusatz = (" " + tr("Die übrig gebliebene lokale Kopie des früheren Bitwarden-Kontos wird mitgelöscht – "
                           "der Tresor auf dem Server bleibt erhalten.") if self.profil._bw_reste() is not None else "")
        d = Adw.AlertDialog(heading=tr("„{titel}“ entfernen?").format(titel=self.profil.titel),
                            body=(tr("Tresorwart vergisst dieses Konto. Die KeePass-Datei selbst bleibt unverändert.")
                                  + zusatz if self.profil.art == ART_KEEPASS else
                                  tr("Tresorwart vergisst dieses Konto. Browser-Profil bzw. Schlüsselbund bleiben "
                                     "unverändert.") + zusatz if self.profil.art in ARTEN_LOKAL else
                                  tr("Tresorwart meldet das Konto ab und löscht seine Einstellungen und lokalen "
                                     "Daten. Der Tresor auf dem Server bleibt unverändert.")))
        d.add_response("nein", tr("Abbrechen"))
        # Übersetzer: Knopf, entfernt das Konto aus Tresorwart
        d.add_response("ja", tr("Entfernen"))
        d.set_response_appearance("ja", Adw.ResponseAppearance.DESTRUCTIVE)
        d.set_close_response("nein")
        d.connect("response", lambda _d, r: r == "ja" and self._entfernen())
        d.present(self)

    def _entfernen(self):
        p, bw = self.profil, self.bw
        self.lauf += 1
        self.stick.vergessen()
        self._beschaeftigt(True)

        def arbeit():
            try:
                bw.abmelden()
            except BwFehler:
                pass          # lokal löschen reicht: ohne Datenverzeichnis ist das Konto abgemeldet
            bw.beenden()
            p.entfernen()

        def fertig(_):
            rest = [k for k in alle_profile() if k.name != p.name]
            self._konto_wechseln(rest[0].name if rest else neuer_name(), alt_entfernt=True)
            self._toast(tr("„{titel}“ entfernt").format(titel=p.titel))

        def fehler(e):
            self._sperr_seite_zeigen(fehler=str(e) if isinstance(e, (BwFehler, RuntimeError))
                                     else tr("Entfernen fehlgeschlagen"))
        self._bw(arbeit, fertig, fehler)

    # ------------------------------------------------------------ Sperrseite
    def _sperr_seite_zeigen(self, fehler: str = "", grund: str = ""):
        neu = self._anmeldung_noetig()
        self.gruppe_einrichten.set_visible(neu)
        self.verbindung.set_visible(not neu)
        kopie = (not self.demo and self.profil.gespeichert() and self.profil._bw_reste() is not None)
        self.knopf_entfernen.set_visible(self.wechseln and self.profil.gespeichert())
        self.knopf_bw_kopie.set_visible(kopie)
        self.gruppe_entfernen.set_visible((self.wechseln and self.profil.gespeichert()) or kopie
                                          or self.stick.eingerichtet())
        self._formular_anpassen()
        if neu:
            self.sperr_status.add_css_class("compact")
            self.sperr_status.set_icon_name("system-users-symbolic")
            self.sperr_status.set_title(tr("Konto einrichten"))
            self.sperr_status.set_description(tr("Anbieter wählen und einmalig anmelden. Tresorwart liest nur."))
            # Übersetzer: Knopf, meldet beim Server an
            self.knopf_entsperren.set_label(tr("Anmelden"))
        else:
            self.sperr_status.remove_css_class("compact")
            self.sperr_status.set_icon_name("changes-prevent-symbolic")
            self.sperr_status.set_title(tr("Tresor gesperrt"))
            self.sperr_status.set_description(GLib.markup_escape_text(grund))
            if self.profil.art in ARTEN_LOKAL:
                self.zeile_server.set_title(tr("Speicher"))
                self.zeile_server.set_subtitle(self.profil.datei or self.profil.titel)
                self.zeile_konto.set_visible(False)
                self.knopf_abmelden.set_visible(False)
            elif self.profil.art == ART_KEEPASS:
                self.zeile_server.set_title(tr("Datei"))
                self.zeile_server.set_subtitle(self.status_bw.get("datei") or self.profil.datei)
                self.zeile_konto.set_title(tr("Schlüsseldatei"))
                self.zeile_konto.set_subtitle(self.status_bw.get("schluesseldatei") or "")
                self.zeile_konto.set_visible(bool(self.status_bw.get("schluesseldatei")))
                self.knopf_abmelden.set_visible(False)
            else:
                url = self.status_bw.get("serverUrl")
                self.zeile_server.set_title(tr("Server"))
                self.zeile_server.set_subtitle(f"{server_name(url)} – {url}" if url else server_name(url))
                self.zeile_konto.set_title(tr("Konto"))
                self.zeile_konto.set_subtitle(self.status_bw.get("userEmail") or "–")
                self.zeile_konto.set_visible(True)
                self.knopf_abmelden.set_visible(True)
            # Übersetzer: Knopf, öffnet den Browser-Speicher bzw. Schlüsselbund
            self.knopf_entsperren.set_label(tr("Öffnen") if self.profil.art in ARTEN_LOKAL
                                            and self.profil.art != ART_FIREFOX else tr("Entsperren"))
        self.sperr_fehler.set_label(fehler)
        self.sperr_fehler.set_visible(bool(fehler))
        self._beschaeftigt(False)
        self.stapel.set_visible_child_name("sperre")
        if not neu:
            self.feld_pw.grab_focus()
        elif self.feld_server.get_visible() and len(self.feld_server.get_text()) <= len("https://"):
            self.feld_server.grab_focus()
        elif self.feld_email.get_visible() and not self.feld_email.get_text():
            self.feld_email.grab_focus()
        elif self.feld_client_id.get_visible() and not self.feld_client_id.get_text():
            self.feld_client_id.grab_focus()
        else:
            self.feld_pw.grab_focus()
        self.stick.seite_gezeigt()

    def _abmelden_fragen(self):
        d = Adw.AlertDialog(heading=tr("Abmelden?"),
                            body=tr("Das Konto vergisst Anmeldung und Server. Danach neu anmelden – "
                                    "mit Hauptpasswort und ggf. 2FA. Der Tresor auf dem Server bleibt unverändert."))
        d.add_response("nein", tr("Abbrechen"))
        d.add_response("ja", tr("Abmelden"))
        d.set_response_appearance("ja", Adw.ResponseAppearance.DESTRUCTIVE)
        d.set_close_response("nein")
        d.connect("response", lambda _d, r: r == "ja" and self._abmelden())
        d.present(self)

    def _abmelden(self):
        self.lauf += 1
        self.stick.vergessen()
        self._beschaeftigt(True)

        def fertig(status):
            self.status_bw = status or {"status": "unauthenticated"}
            self._formular_laden()
            self._sperr_seite_zeigen()

        def fehler(e):
            self._sperr_seite_zeigen(fehler=str(e) if isinstance(e, BwFehler) else tr("Abmelden fehlgeschlagen"))

        self._bw(lambda: (self.bw.abmelden(), self.bw.status())[1], fertig, fehler)

    def _beschaeftigt(self, ja: bool):
        self.knopf_entsperren.set_sensitive(not ja)
        self.stick.knopf.set_sensitive(not ja)
        self.stick.vergessen_zeile.set_sensitive(not ja)
        self.knopf_abmelden.set_sensitive(not ja)
        self.knopf_entfernen.set_sensitive(not ja)
        self.knopf_bw_kopie.set_sensitive(not ja)
        self.konten_knopf.set_sensitive(not ja)
        self.sperr_dreher.set_visible(ja)

    def _entsperren_klick(self):
        if not self.knopf_entsperren.get_sensitive():
            return   # läuft schon (Enter während Anmelden/Abmelden)
        pw = self.feld_pw.get_text()
        # KeePass-Dateien können allein mit Schlüsseldatei geschützt sein
        nur_schluessel = self._ist_keepass() and bool(
            self.feld_schluessel.get_text().strip() if self._anmeldung_noetig()
            else getattr(self.bw, "schluesseldatei", None))
        ohne_pw = self._lokale_art() is not None       # Browser/Schlüsselbund: Passwort nur bei Firefox, optional
        if not pw and not nur_schluessel and not ohne_pw:
            self.feld_pw.grab_focus()
            return
        weg = self._weg()
        if self._anmeldung_noetig() and self._lokale_art():
            einst = self._einrichtung_lesen()
            if isinstance(einst, str):
                self._sperr_seite_zeigen(fehler=einst)
                return
            alt, self.bw = self.bw, lokaler_tresor.LokalClient(einst["art"], einst["datei"], einst["app"],
                                                               einst["name"])
            self._bw(alt.beenden)
            arbeit = functools.partial(self._lokal_einrichten, einst, pw)
        elif self._anmeldung_noetig() and self._ist_keepass():
            einst = self._einrichtung_lesen()
            if isinstance(einst, str):
                self._sperr_seite_zeigen(fehler=einst)
                return
            alt, self.bw = self.bw, keepass.KeePassClient(einst["datei"], einst["schluessel"] or None)
            self._bw(alt.beenden)
            arbeit = functools.partial(self._keepass_einrichten, einst, pw)
        elif self._anmeldung_noetig():
            einst = self._einrichtung_lesen()
            if isinstance(einst, str):
                self._sperr_seite_zeigen(fehler=einst)
                return
            if not isinstance(self.bw, BwClient) and not self.demo:
                alt, self.bw = self.bw, BwClient(self.profil.bw_verzeichnis)
                self._bw(alt.beenden)
            code = self.feld_code.get_text().strip() or None if self.feld_code.get_visible() else None
            cid = self.feld_client_id.get_text().strip()
            csec = self.feld_client_secret.get_text().strip()
            self.feld_code.set_text("")
            self.feld_client_secret.set_text("")
            arbeit = functools.partial(self._anmelden_arbeit, einst, pw, code, cid, csec)
            del csec
        else:
            arbeit = functools.partial(self.bw.entsperren, pw)
        arbeit = self.stick.einpacken(arbeit, pw)
        del pw  # nur noch im partial bis zum Ende des Aufrufs
        self._entsperren_start(arbeit, weg)

    def _entsperren_start(self, arbeit, weg: str = ""):
        """Entsperren/Anmelden im Hintergrund; arbeit wirft BwFehler mit anzeigbarem Text."""
        lauf = self.lauf
        self.feld_pw.set_text("")
        self._beschaeftigt(True)
        self.sperr_fehler.set_visible(False)

        def fehler(e):
            if client.entsperrt:                # nie offen hinter der Sperrseite stehen lassen
                self._bw(client.sperren)
            if lauf != self.lauf:
                return
            text = str(e) if isinstance(e, BwFehler) else tr("Entsperren fehlgeschlagen")
            low = text.lower()
            if isinstance(e, BwCodeNoetig):
                if weg == "email":
                    text = tr("Der Code ist per E-Mail unterwegs. Code eintragen, Hauptpasswort erneut "
                              "eingeben und nochmal „Anmelden“.")
                elif weg in ("app", "yubikey"):
                    text = tr("Bitte den 2FA-Code eintragen.")
                elif weg == "passwort":
                    text = tr("Der Server verlangt einen Code: bei „Anmeldung“ das 2FA-Verfahren wählen. "
                              "Verlangt Bitwarden eine Bestätigung des neuen Geräts per E-Mail, geht das "
                              "nur mit „API-Schlüssel“.")
            elif "two-step token is invalid" in low or "invalid two-step" in low:
                text = tr("2FA-Code falsch oder abgelaufen")
            elif "client_id or client_secret is incorrect" in low or "invalid_client" in low:
                text = tr("API-Schlüssel (client_id/client_secret) falsch")
            elif falsches_passwort(low):
                text = (tr("E-Mail oder Hauptpasswort falsch") if self._anmeldung_noetig()
                        else tr("Hauptpasswort falsch"))
            elif any(t in low for t in ("self-signed certificate", "unable to verify", "unable to get local issuer",
                                         "certificate has expired")):
                text = tr("Zertifikat des Servers wird nicht anerkannt. Bei eigener Zertifizierungsstelle "
                          "unter „Erweitert“ die CA-Datei angeben.")
            elif any(t in low for t in ("enotfound", "econnrefused", "etimedout", "fetch failed")):
                text = tr("Server nicht erreichbar – Adresse und Netz prüfen.")
            self._sperr_seite_zeigen(fehler=text)

        client = self.bw
        self._bw(arbeit, lambda _: self._entsperrt(lauf, client), fehler)

    def _einrichtung_lesen(self) -> dict | str:
        """Angaben aus dem Formular (nichts Geheimes) – oder eine Fehlermeldung."""
        art = self._gewaehlte_art()
        if art in ARTEN_LOKAL:
            if art == ART_SCHLUESSELBUND:
                return {"art": art, "datei": "", "app": "", "name": tr("GNOME-Schlüsselbund"),
                        "anzeige": self.feld_name.get_text().strip()}
            i = self.feld_profil.get_selected()
            if not self._lokal_quellen or i >= len(self._lokal_quellen):
                return tr("Kein Browser-Profil mit gespeicherten Passwörtern gefunden")
            q = self._lokal_quellen[i]
            return {"art": art, "datei": q.pfad, "app": q.app, "name": q.name,
                    "anzeige": self.feld_name.get_text().strip()}
        if self._ist_keepass():
            if not keepass.verfuegbar():
                return keepass.INSTALLIEREN
            datei = Path(self.feld_datei.get_text().strip()).expanduser()
            if not datei.is_file():
                return tr("KeePass-Datei nicht gefunden")
            schl = self.feld_schluessel.get_text().strip()
            if schl and not Path(schl).expanduser().is_file():
                return tr("Schlüsseldatei nicht gefunden")
            return {"datei": str(datei.resolve()), "schluessel": str(Path(schl).expanduser().resolve()) if schl else "",
                    "anzeige": self.feld_name.get_text().strip()}
        url = ANBIETER[self.feld_anbieter.get_selected()][1]
        server = (url or self.feld_server.get_text().strip()).rstrip("/")
        if not server.startswith("https://") or len(server) <= len("https://"):
            return tr("Server-Adresse muss mit https:// beginnen")
        weg = self._weg()
        email = self.feld_email.get_text().strip()
        if weg != "apikey" and "@" not in email:
            return tr("E-Mail-Adresse fehlt")
        if weg == "apikey" and not (self.feld_client_id.get_text().strip()
                                    and self.feld_client_secret.get_text().strip()):
            return tr("client_id und client_secret eintragen")
        ca = self.feld_ca.get_text().strip()
        if ca and not Path(ca).expanduser().is_file():
            return tr("Datei der Zertifizierungsstelle nicht gefunden")
        return {"server": server, "weg": weg, "email": email, "anzeige": self.feld_name.get_text().strip(),
                "ca": str(Path(ca).expanduser()) if ca else "",
                "alt_server": (self.status_bw.get("serverUrl") or "").rstrip("/")}

    def _keepass_einrichten(self, einst: dict, pw: str):
        self.bw.entsperren(pw)
        neu = self.bw.status()

        gemeint = self.profil      # das Konto beim Klick – nie ein inzwischen anderes ändern

        def uebernehmen(_):
            self.status_bw = neu
            if self.profil is not gemeint:
                return
            p = self.profil
            frueher = self._bw_beschreibung(p)
            reste = p.art_wechseln(ART_KEEPASS)    # ehemals Bitwarden: lokale Kopie erst nach Rückfrage weg
            p.browser_app = ""
            p.art, p.datei, p.schluesseldatei, p.anzeige = ART_KEEPASS, einst["datei"], einst["schluessel"], \
                einst["anzeige"]
            p.server = p.email = ""
            p.speichern()
            if self.wechseln:
                zuletzt_merken(p.name)
            self._titel_setzen()
            if reste:
                self._bw_reste_fragen(p, frueher)
        GLib.idle_add(_einmal, uebernehmen, None)

    def _lokal_einrichten(self, einst: dict, pw: str):
        self.bw.entsperren(pw)
        neu = self.bw.status()

        gemeint = self.profil      # das Konto beim Klick – nie ein inzwischen anderes ändern

        def uebernehmen(_):
            self.status_bw = neu
            if self.profil is not gemeint:
                return
            p = self.profil
            frueher = self._bw_beschreibung(p)
            reste = p.art_wechseln(einst["art"])   # ehemals Bitwarden: lokale Kopie erst nach Rückfrage weg
            p.art, p.datei, p.browser_app = einst["art"], einst["datei"], einst["app"]
            p.anzeige = einst["anzeige"] or einst["name"]
            p.server = p.email = p.schluesseldatei = ""
            p.speichern()
            if self.wechseln:
                zuletzt_merken(p.name)
            self._titel_setzen()
            if reste:
                self._bw_reste_fragen(p, frueher)
        GLib.idle_add(_einmal, uebernehmen, None)

    @staticmethod
    def _bw_beschreibung(p: Profil) -> str:
        if p.art != ART_BITWARDEN:
            return ""
        teile = [t for t in (p.email, urlsplit(p.server).hostname if p.server else "") if t]
        return " · ".join(teile)

    def _bw_reste_fragen(self, p: Profil, frueher: str):
        """Die übrig gebliebene lokale Kopie eines früheren Bitwarden-Kontos nur nach Rückfrage
        löschen – und nie, solange sie angemeldet oder in Benutzung ist (dann gar nicht erst fragen)."""
        if self._bw_kopie_laeuft:
            return            # Doppelklick: Prüfung/Rückfrage läuft schon
        self._bw_kopie_laeuft = True

        def geprueft(grund):
            if grund:
                self._bw_reste_hinweis(grund, nichts_geloescht=True)
                return
            if frueher:
                absatz = tr("Auf diesem Rechner liegt noch die lokale, verschlüsselte Kopie des früheren "
                            "Bitwarden-Kontos ({konto}): Server-Einstellung und Zwischenspeicher des Tresors."
                            ).format(konto=frueher)
            else:
                absatz = tr("Auf diesem Rechner liegt noch die lokale, verschlüsselte Kopie des früheren "
                            "Bitwarden-Kontos: Server-Einstellung und Zwischenspeicher des Tresors.")
            d = Adw.AlertDialog(
                heading=tr("Lokale Bitwarden-Kopie löschen?"),
                body=absatz + "\n\n"
                     + tr("Gelöscht wird nur diese lokale Kopie. Der Tresor auf dem Server bleibt vollständig "
                          "erhalten – es geht kein Passwort verloren. KeePass-Dateien, Browserprofile und der "
                          "Schlüsselbund werden nicht angefasst.") + "\n\n"
                     + tr("Wer das Bitwarden-Konto später wieder nutzt, meldet sich einfach neu an. Behalten "
                          "geht auch – löschen lässt sich die Kopie später auf der Sperrseite."))
            # Übersetzer: Knopf, behält die lokale Kopie
            d.add_response("nein", tr("Behalten"))
            d.add_response("ja", tr("Lokale Kopie löschen"))
            d.set_response_appearance("ja", Adw.ResponseAppearance.DESTRUCTIVE)
            d.set_default_response("nein")
            d.set_close_response("nein")
            d.connect("response", lambda _d, r: self._bw_reste_loeschen(p) if r == "ja" else self._bw_kopie_fertig())
            d.present(self)
        # über die bw-Reihe: läuft erst, nachdem der alte bw-Prozess beendet ist
        self._bw(p.bw_reste_hindernis, geprueft, lambda e: self._bw_reste_hinweis(str(e), True))

    def _bw_kopie_fertig(self):
        self._bw_kopie_laeuft = False

    def _bw_reste_hinweis(self, grund: str, nichts_geloescht: bool):
        self._bw_kopie_fertig()
        d = Adw.AlertDialog(
            heading=tr("Lokale Kopie nicht gelöscht") if nichts_geloescht
            else tr("Lokale Kopie nur teilweise gelöscht"),
            body=f"{grund}\n\n" + (
                tr("Es wurde nichts gelöscht. Später noch einmal versuchen – über „Lokale Bitwarden-Kopie "
                   "löschen“ auf der Sperrseite.") if nichts_geloescht else
                tr("Ein Teil der lokalen Kopie ist schon weg, der Rest liegt noch da. Der Tresor auf dem "
                   "Server ist davon nicht betroffen. Über „Lokale Bitwarden-Kopie löschen“ auf der "
                   "Sperrseite erneut versuchen.")))
        d.add_response("ok", tr("Verstanden"))
        d.present(self)

    def _bw_reste_loeschen(self, p: Profil):
        def fertig(_):
            self._bw_kopie_fertig()
            self._toast(tr("Lokale Bitwarden-Kopie gelöscht. Der Tresor auf dem Server ist unverändert."))
            if self.profil is p and self.stapel.get_visible_child_name() == "sperre":
                self._sperr_seite_zeigen()

        def fehler(e):
            if isinstance(e, RuntimeError):
                self._bw_reste_hinweis(str(e), nichts_geloescht=True)
            else:
                art = type(e).__name__
                self._bw_reste_hinweis(tr("Löschen fehlgeschlagen ({fehlerart}).").format(fehlerart=art),
                                       nichts_geloescht=False)
        self._bw(p.bw_reste_loeschen, fertig, fehler)

    def _anmelden_arbeit(self, einst: dict, pw: str, code: str | None, cid: str, csec: str):
        self.bw.ca_datei = einst["ca"] or None
        if einst["server"] != einst["alt_server"]:
            self.bw.server_setzen(einst["server"])
        if einst["weg"] == "apikey":
            self.bw.anmelden_apikey(cid, csec, pw)
        else:
            self.bw.anmelden(einst["email"], pw, ANMELDEWEG_METHODE[einst["weg"]], code)
        neu = self.bw.status()   # bw serve läuft schon: Millisekunden

        def uebernehmen(_):
            self.status_bw = neu
            p = self.profil
            p.server, p.anmeldeweg, p.ca_datei, p.anzeige = einst["server"], einst["weg"], einst["ca"], einst["anzeige"]
            p.art, p.datei, p.schluesseldatei, p.browser_app = ART_BITWARDEN, "", "", ""
            p.email = neu.get("userEmail") or einst["email"]
            p.speichern()
            if self.wechseln:
                zuletzt_merken(p.name)
            self._titel_setzen()
        GLib.idle_add(_einmal, uebernehmen, None)

    def _entsperrt(self, lauf: int, client=None):
        if lauf != self.lauf:
            # inzwischen gesperrt/abgemeldet/gewechselt: was dieses Entsperren geöffnet hat, wieder zu
            if client is not None:
                self._bw(client.sperren)
            return
        self.status_bw["status"] = "unlocked"
        self.stick.entsperrt()
        self.autosperre.starten()
        if self.stick.bildschirm_gesperrt():     # sperrte, während entsperrt wurde: Signal ist schon vorbei
            self._auto_gesperrt(tr("Bildschirm gesperrt"))
            return
        self.leck_status = tr("Lese Tresor …")
        self.eintraege = []
        self._liste_fuellen()
        self.stapel.set_visible_child_name("liste")
        self._einlesen(synchronisieren=True)

    def _einlesen(self, synchronisieren: bool):
        """1. lokalen Stand sofort zeigen, 2. im Hintergrund synchronisieren, 3. Lecks prüfen."""
        self.lauf += 1          # ältere Lese-/Leck-Ergebnisse verwerfen
        lauf = self.lauf
        cache = self._staerke_cache

        def stark(pw, hinweise):
            h = modell.sha1_hex(pw)
            if h not in cache:
                cache[h] = self.staerke_fn(pw, hinweise)
            return cache[h]

        def lesen():
            uebersprungen: list[str] = []
            es = modell.aus_bw_liste(self.bw.eintraege(), stark, uebersprungen)
            for ort in uebersprungen:
                print("Tresorwart: Eintrag übersprungen:", ort, file=sys.stderr)
            return es, len(uebersprungen)

        def sync_lesen():
            self.bw.synchronisieren()
            return lesen()

        def uebersprungen_melden(n):
            self._uebersprungen = n
            if n:
                self._toast(ntr("{n} Eintrag ließ sich nicht lesen und fehlt in der Liste",
                                "{n} Einträge ließen sich nicht lesen und fehlen in der Liste",
                                n).format(n=zahl(n)))

        def gelesen(erg):
            if lauf != self.lauf:
                return
            es, n = erg
            self.eintraege = es
            self.leck_status = tr("Prüfe Datenlecks …")
            uebersprungen_melden(n)
            self._neu_bewerten()
            if synchronisieren:
                self._bw(sync_lesen, synchronisiert, sync_fehler)
            else:
                lecks_pruefen()

        def sync_fehler(e):
            if lauf != self.lauf:
                return
            if not self.bw.entsperrt:
                fehler(e)
                return
            self._toast(tr("Neu einlesen fehlgeschlagen – letzter Stand") if self._ist_keepass_konto()
                        else tr("Abgleich mit dem Server fehlgeschlagen – lokaler Stand"))
            lecks_pruefen()

        def synchronisiert(erg):
            if lauf != self.lauf:
                return
            es, n = erg
            self.eintraege = es
            uebersprungen_melden(n)
            self._neu_bewerten()
            lecks_pruefen()

        def lecks_pruefen():
            hashes = [e.pw_sha1 for e in self.eintraege if e.pw_sha1]
            halt = self.hibp.halt
            im_hintergrund(lambda: self.hibp.pruefe(hashes, halt), lecks_da, lambda e: None)

        def lecks_da(lecks):
            if lauf != self.lauf or lecks is None:
                return
            self.lecks = lecks
            fehl = sum(1 for v in lecks.values() if v is None)
            self.leck_status = tr("Leck-Prüfung fehlgeschlagen (kein Netz?)") if fehl else ""
            self._neu_bewerten()

        def fehler(e):
            if lauf == self.lauf:
                self.sperren(tr("Lesen fehlgeschlagen: {fehler}").format(fehler=e) if isinstance(e, BwFehler)
                             else tr("Lesen fehlgeschlagen"))

        self._bw(lesen, gelesen, fehler)

    def _neu_pruefen(self):
        if not self.bw.entsperrt:
            self.ausfall_pruefen()
            return
        self.hibp.leeren()
        self.lecks = None
        self.leck_status = tr("Prüfe neu …")
        self._einlesen(synchronisieren=True)

    def sperren(self, grund: str = ""):
        self.lauf += 1
        self.stick.gesperrt()
        # zuerst bw beenden (Schlüssel weg) – erst danach gibt die Autosperre den Ruhezustand frei
        self.bw.sperren()
        self.autosperre.anhalten()
        self.ablage.leeren()
        self._dialoge_schliessen()
        if hasattr(self.toasts, "dismiss_all"):     # ab libadwaita 1.7; Hinweise nennen Einträge beim Namen
            self.toasts.dismiss_all()
        self.eintraege = []
        self.suche.set_text("")
        self.abgleich._ordner_cache = None          # keine Einträge nach dem Sperren im Speicher halten
        self._dubl_gruppen, self._gruppe_von, self._rang, self._seiten = [], {}, {}, {}
        self.lecks = None
        self._staerke_cache = {}         # neues Objekt: ein noch laufender Lesevorgang füllt nur das alte
        self.hibp.abbrechen()
        self.ausgewaehlt = None
        self.abgleich.verwerfen()
        self.fortschritt.beenden()
        self._nachbau_anhalten()
        self._zeilen.clear()
        self.liste.remove_all()
        self.inhalt_scroll.set_child(None)
        self.inhalt_titel.set_title(tr("Übersicht"))
        self._auf_uebersicht = True
        self._zurueck_setzen()
        self.split.set_show_content(False)
        self.status_bw["status"] = "unauthenticated" if self._anmeldung_noetig() else "locked"
        self._sperr_seite_zeigen(grund=grund)
        if not self._anmeldung_noetig():
            self._bw(self.bw.starten)   # frisches bw vorwärmen, damit das nächste Entsperren schnell ist

    def _dialoge_schliessen(self):
        """Beim Sperren: offene Dialoge zeigen sonst weiter Zugänge und Notizen. Eingaben vorher leeren.
        EN: open dialogs would keep showing logins and notes after locking; clear inputs first."""
        for d in list(self.get_dialogs()):
            felder_leeren(d)
            d.force_close()

    def _auto_gesperrt(self, grund: str):
        if self.bw.entsperrt or self.eintraege:
            self.sperren(tr("Automatisch gesperrt: {grund}").format(grund=grund))
        else:
            self.autosperre.anhalten()

    def _aktivitaet(self, ctrl, ereignis=None):
        ereignis = ereignis or ctrl.get_current_event()
        if ereignis is not None and ereignis.get_event_type() in (
                Gdk.EventType.KEY_PRESS, Gdk.EventType.BUTTON_PRESS, Gdk.EventType.SCROLL, Gdk.EventType.TOUCH_BEGIN):
            self.autosperre.aktivitaet()
        return False

    def _schliessen(self, *_):
        self.lauf += 1
        self.stick.anhalten()
        self.fortschritt.beenden()
        self.bw.beenden()
        self.hibp.abbrechen()
        self.abgleich.verwerfen()
        self._nachbau_anhalten()
        self.autosperre.anhalten()
        self.ablage.leeren()
        self.eintraege = []
        self._bw_reihe.shutdown(wait=False, cancel_futures=True)
        return False

    # -------------------------------------------------------------- Bewertung
    def _verzeichnis_da(self, verz: Verzeichnis):
        self.verz = verz
        if self.eintraege:
            self._neu_bewerten()

    def _einstellungen(self) -> pruefung.Einstellungen:
        return pruefung.Einstellungen(alt_tage=self.profil.alt_tage, zweifa_extern=set(self.profil.zweifa_extern),
                                      extra_wichtig=dict(self.profil.extra_wichtig))

    def _neu_bewerten(self):
        self.abgleich.allgemein.pw_daten_anwenden(self.eintraege)
        pruefung.bewerten(self.eintraege, self.lecks, self.verz, self._einstellungen())
        if self.abgleich.ergebnis is not None:
            abgleich.nachziehen(self.abgleich.ergebnis.funde, self.eintraege)
        self._liste_fuellen()

    # ------------------------------------------------------------------ Liste
    def _zeile_bauen(self, e: Eintrag) -> Adw.ActionRow:
        zeile = Adw.ActionRow(use_markup=False, activatable=True, subtitle_lines=1)
        zeile.eintrag = e
        zeile.punkt = punkt(e.ampel)
        zeile.add_prefix(zeile.punkt)
        zeile.stern = Gtk.Image(icon_name="starred-symbolic", css_classes=["dim-label"])
        zeile.add_suffix(zeile.stern)
        return zeile

    def _zeile_setzen(self, zeile: Adw.ActionRow, e: Eintrag):
        zeile.eintrag = e
        zeile.set_title(e.name or tr("(ohne Namen)"))
        zeile.set_subtitle(" · ".join(x for x in (e.benutzer, (e.domains or e.hosts or [""])[0]) if x))
        for k in list(zeile.punkt.get_css_classes()):
            if k.startswith("ampel-"):
                zeile.punkt.remove_css_class(k)
        zeile.punkt.add_css_class(f"ampel-{e.ampel}")
        zeile.punkt.set_tooltip_text("\n".join([AMPEL_NAME.get(e.ampel, "")] + [f"• {b.text}" for b in pruefung.gruende(e)]))
        zeile.punkt.update_property([Gtk.AccessibleProperty.LABEL], [AMPEL_NAME.get(e.ampel, "")])
        zeile.stern.set_visible(e.wichtigkeit >= 3)
        zeile.stern.set_tooltip_text(tr("Sehr wichtig: {grund}").format(grund=e.wichtigkeit_grund))

    def _liste_fuellen(self):
        """Zeilen nur neu bauen, wenn sich die Einträge ändern – sonst an Ort und Stelle aktualisieren."""
        self._seiten = pruefung.seiten_anzahl(self.eintraege)
        self._dubl_gruppen = abgleich.dubletten_gruppen(self.eintraege)
        self._gruppe_von = {e.id: (i, g) for i, g in enumerate(self._dubl_gruppen) for e in g}
        self._rang_berechnen()
        ids = {e.id for e in self.eintraege}
        weg = [i for i in self._zeilen if i not in ids]
        if len(weg) > len(self._zeilen) // 2:
            self._zeilen.clear()
            self.liste.remove_all()
        else:                                  # nur Einzelne weg (z. B. nach dem Zusammenführen)
            for i in weg:
                self.liste.remove(self._zeilen.pop(i))
        self._nachbau_anhalten()
        for e in self.eintraege:
            if e.id in self._zeilen:
                self._zeile_setzen(self._zeilen[e.id], e)
        # große Tresore: die obersten Zeilen sofort, den Rest in Häppchen, damit das Fenster bedienbar bleibt
        # EN: large vaults: top rows at once, the rest in small batches so the window stays responsive
        self._offen = sorted({e.id: e for e in self.eintraege if e.id not in self._zeilen}.values(),
                             key=lambda e: (self._passt(e), -self._rang.get(e.id, 0)))
        self._zeilen_anlegen(ZEILEN_SOFORT)
        if self._offen:
            self._nachbau = GLib.idle_add(self._nachbauen)
        self._liste_ordnen()
        gewaehlt = self._zeile_von(self.ausgewaehlt) if self.ausgewaehlt else None
        if gewaehlt is not None:
            if self.liste.get_selected_row() is not gewaehlt:
                self.liste.select_row(gewaehlt)
            self._details_zeigen(gewaehlt.eintrag)
        else:
            self.ausgewaehlt = None
            if self.inhalt_titel.get_title() == ANDERE_SPEICHER:
                self.abgleich.zeigen()      # Abgleich offen lassen, wenn die Liste neu bewertet wird
            else:
                self._uebersicht_zeigen()
        self._fuss_aktualisieren()

    def _zeilen_anlegen(self, n: int):
        for _ in range(min(n, len(self._offen))):
            self._zeile_anlegen(self._offen.pop())

    def _zeile_anlegen(self, e: Eintrag) -> Adw.ActionRow:
        z = self._zeilen[e.id] = self._zeile_bauen(e)
        self._zeile_setzen(z, e)
        self.liste.append(z)                 # die Liste sortiert selbst ein
        return z

    def _nachbauen(self) -> bool:
        ende = time.monotonic() + 0.012
        while self._offen and time.monotonic() < ende:
            self._zeilen_anlegen(5)
        if self._offen:
            return GLib.SOURCE_CONTINUE
        self._nachbau = 0
        return GLib.SOURCE_REMOVE

    def _nachbau_anhalten(self):
        if self._nachbau:
            GLib.source_remove(self._nachbau)
            self._nachbau = 0
        self._offen = []

    def _zeile_von(self, eintrag_id: str) -> Adw.ActionRow | None:
        """Zeile zum Eintrag, notfalls sofort gebaut."""
        z = self._zeilen.get(eintrag_id)
        if z is None and (e := next((x for x in self._offen if x.id == eintrag_id), None)) is not None:
            self._offen.remove(e)
            z = self._zeile_anlegen(e)
        return z

    def _liste_ordnen(self):
        """Neu sortieren und filtern. GTK baut dabei jedes Mal alle Zwischenüberschriften neu – hier nur
        einmal am Ende. EN: re-sort and re-filter; GTK rebuilds all headers each time, do it once at the end."""
        self._ohne_koepfe = True
        try:
            self.liste.invalidate_sort()
            self.liste.invalidate_filter()
        finally:
            self._ohne_koepfe = False
        self.liste.invalidate_headers()

    def _dubletten_ansicht(self) -> bool:
        return self.filter.get_selected() < len(FILTER) and FILTER[self.filter.get_selected()][0] == "dublette"

    def _rang_berechnen(self):
        if self._dubletten_ansicht():
            # je Konto-Gruppe zusammen, jüngster Eintrag (der bleibt) zuerst
            # EN: grouped per account, youngest entry (the one kept) first
            ohne = len(self._dubl_gruppen)
            reihe = sorted(self.eintraege, key=lambda e: (self._gruppe_von.get(e.id, (ohne, None))[0],
                                                          self._gruppe_von[e.id][1].index(e) if e.id in self._gruppe_von
                                                          else 0))
        else:
            reihe = pruefung.sortiert(self.eintraege, self._sortier_art())
        self._rang = {e.id: i for i, e in enumerate(reihe)}

    def _suche_geaendert(self):
        self._treffer_zuerst()
        self.liste.invalidate_filter()

    def _treffer_zuerst(self):
        """Liste noch im Aufbau: passende Einträge vorziehen, sonst stünde dort kurz „Nichts gefunden“.
        EN: list still being built: create matching rows first."""
        if self._offen:
            self._offen.sort(key=self._passt)       # gebaut wird von hinten
            self._zeilen_anlegen(ZEILEN_SOFORT)

    def _filter_geaendert(self):
        self._rang_berechnen()
        self._treffer_zuerst()
        self._liste_ordnen()

    def _sortieren(self, a, b) -> int:
        return self._rang.get(a.eintrag.id, 0) - self._rang.get(b.eintrag.id, 0)

    def _sortier_art(self) -> str:
        return pruefung.SORTIERUNGEN[self.sortierung.get_selected()][0]

    def _sortierung_geaendert(self):
        art = self._sortier_art()
        self._rang_berechnen()
        self.liste.invalidate_sort()
        self.liste.invalidate_headers()
        if self.profil.sortierung != art:
            self.profil.sortierung = art
            if not self.demo and self.profil.gespeichert():
                self.profil.speichern()

    def _kopfzeile(self, zeile, davor):
        """Zwischenüberschrift, wenn die Gruppe wechselt (Seite, Anfangsbuchstabe, Alter …)."""
        if self._ohne_koepfe:
            return
        if self._dubletten_ansicht():
            self._dubletten_kopf(zeile, davor)
            return
        art = self._sortier_art()
        g = pruefung.gruppe(zeile.eintrag, art, self._seiten)
        if davor is not None and pruefung.gruppe(davor.eintrag, art, self._seiten) == g:
            zeile.set_header(None)
            return
        kopf = zeile.get_header()
        if not isinstance(kopf, Gtk.Label):
            kopf = Gtk.Label(xalign=0, css_classes=["heading", "dim-label"], margin_start=12, margin_top=10,
                             margin_bottom=4, ellipsize=3)
        kopf.set_label(g)
        zeile.set_header(kopf)

    def _dubletten_kopf(self, zeile, davor):
        """Kopf je Konto-Gruppe: Seite · Benutzer · Anzahl · Passwort gleich/verschieden, Knopf Zusammenführen.
        EN: heading per account group with a merge button."""
        nr, gruppe = self._gruppe_von.get(zeile.eintrag.id, (None, None))
        if gruppe is None or (davor is not None and self._gruppe_von.get(davor.eintrag.id, (None,))[0] == nr):
            zeile.set_header(None)
            return
        e0 = gruppe[0]
        gleich = len({e.pw_sha1 for e in gruppe}) == 1
        teile = [(e0.domains or e0.hosts or ["?"])[0], e0.benutzer or tr("(ohne Benutzer)"),
                 ntr("{n} Eintrag", "{n} Einträge", len(gruppe)).format(n=len(gruppe)),
                 tr("gleiches Passwort") if gleich else tr("verschiedene Passwörter")]
        box = Gtk.Box(spacing=6, margin_start=12, margin_end=6, margin_top=10, margin_bottom=4)
        box.append(Gtk.Label(label=" · ".join(teile), xalign=0, hexpand=True, ellipsize=3,
                             css_classes=["heading", "dim-label"], tooltip_text=" · ".join(teile)))
        if not abgleich.eindeutig(gruppe):
            # Übersetzer: Hinweis am Gruppenkopf – diese Dubletten bitte vor dem Zusammenführen ansehen
            box.append(Gtk.Label(label=tr("prüfen"), css_classes=["caption", "warning"]))
        if (self.abgleich.darf_schreiben and self.profil.art in (ART_BITWARDEN, ART_KEEPASS)
                and not any(e.geteilt for e in gruppe)):
            k = Gtk.Button(label=tr("Zusammenführen …"), css_classes=["flat", "caption"],
                           sensitive=not self.abgleich.schreibt,
                           tooltip_text=tr("Vorschau zeigt, was bleibt und was mitkommt"))
            k.connect("clicked", lambda *_: self.abgleich.gruppe_zusammenfuehren_fragen(gruppe))
            box.append(k)
        zeile.set_header(box)

    def _fuss_aktualisieren(self):
        z = pruefung.zusammenfassung(self.eintraege)
        gesamt = z["gesamt"]
        # Übersetzer: Zähler im Fuß der Liste, „rot/gelb/grün“ = Ampelfarbe
        text = " · ".join([ntr("{n} Eintrag", "{n} Einträge", gesamt).format(n=gesamt),
                           tr("{n} rot").format(n=z["rot"]), tr("{n} gelb").format(n=z["gelb"]),
                           tr("{n} grün").format(n=z["gruen"])])
        if self.leck_status:
            text += f"\n{self.leck_status}"
        if not self.zxcvbn_da:
            text += "\n" + tr("zxcvbn fehlt – Stärke nur grob geschätzt")
        self.fuss.set_label(text)

    def _filtern(self, zeile) -> bool:
        return self._passt(zeile.eintrag)

    def _passt(self, e: Eintrag) -> bool:
        f = FILTER[self.filter.get_selected()][0] if self.filter.get_selected() < len(FILTER) else "alle"
        if f in (ROT, GELB, GRUEN) and e.ampel != f:
            return False
        if f == "verbesserung" and not any(b.art in ("2fa", "passkey") for b in e.befunde):
            return False
        if f in BEFUND_FILTER and not any(b.art == f for b in e.befunde):
            return False
        q = self.suche.get_text().strip().casefold()
        if q:
            return q in e.suchtext
        return True

    def _zeile_gewaehlt(self, _liste, zeile):
        if zeile is None:
            return
        self.ausgewaehlt = zeile.eintrag.id
        self._details_zeigen(zeile.eintrag)
        self.split.set_show_content(True)

    def eintrag_zeigen(self, eintrag_id: str):
        """Springt zu einem Tresor-Eintrag (z. B. aus dem Abgleich); Suche/Filter zurücksetzen."""
        zeile = self._zeile_von(eintrag_id)
        if zeile is None:
            return
        self.suche.set_text("")
        self.filter.set_selected(0)
        self.liste.invalidate_filter()
        self.liste.select_row(zeile)

    # ---------------------------------------------------------------- Inhalt
    def _zurueck_setzen(self):
        self.knopf_zurueck.set_visible(not self.split.get_collapsed() and not self._auf_uebersicht)

    def _zur_uebersicht(self) -> bool:
        self.ausgewaehlt = None
        self.liste.unselect_all()
        self._uebersicht_zeigen()
        return True

    def _uebersicht_zeigen(self):
        self.inhalt_titel.set_title(tr("Übersicht"))
        self.inhalt.set_title(tr("Übersicht"))
        self._auf_uebersicht = True
        self._zurueck_setzen()
        z = pruefung.zusammenfassung(self.eintraege)
        seite = Adw.PreferencesPage()
        g = Adw.PreferencesGroup(title=tr("Zustand des Tresors"))
        reihe = Gtk.Box(spacing=12, homogeneous=True, margin_top=6, margin_bottom=6)
        for stufe, zahl, text in ((ROT, z["rot"], tr("Handlungsbedarf")), (GELB, z["gelb"], tr("Prüfen")),
                                  (GRUEN, z["gruen"], tr("In Ordnung"))):
            innen = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, margin_top=14, margin_bottom=14)
            innen.append(punkt(stufe, 14))
            innen.append(Gtk.Label(label=str(zahl), css_classes=["zahl"]))
            innen.append(Gtk.Label(label=text, css_classes=["dim-label"]))
            k = Gtk.Button(child=innen, css_classes=["card", "activatable"],
                           tooltip_text=tr("In der Liste zeigen"))
            k.connect("clicked", lambda _k, st=stufe: self._filter_setzen(st))
            reihe.append(k)
        g.add(reihe)
        seite.add(g)

        d = Adw.PreferencesGroup(title=tr("Was ist zu tun?"))
        for art, titel, sub in (("leck", tr("Passwörter in Datenlecks"), tr("sofort ändern")),
                                ("mehrfach", tr("Mehrfach genutzte Passwörter"), tr("ein Leck öffnet mehrere Konten")),
                                ("dublette", tr("Doppelte Einträge"), tr("gleiche Seite, gleicher Benutzer")),
                                ("schwach", tr("Schwache Passwörter"), tr("leicht zu erraten")),
                                ("2fa", tr("2FA möglich, aber nicht im Tresor"), tr("wichtige Konten zuerst")),
                                ("alt", tr("Lange nicht geändert"), tr("über ein Jahr alt")),
                                ("http", tr("Unverschlüsselte Adressen"), tr("http statt https")),
                                ("passkey", tr("Passkey möglich"), tr("bequemer und sicherer als Passwort"))):
            n = sum(1 for e in self.eintraege for b in e.befunde if b.art == art)
            r = Adw.ActionRow(title=titel, subtitle=sub, activatable=bool(n))
            r.add_suffix(Gtk.Label(label=str(n), css_classes=["title-3"] if n else ["dim-label"]))
            if n:
                r.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
                r.connect("activated", lambda _r, a=art: self._filter_setzen(a))
            d.add(r)
        seite.add(d)
        if self._dubl_gruppen:
            seite.add(self._dubletten_gruppe())
        if self.eintraege and (self.demo or self.profil.art in (ART_BITWARDEN, ART_KEEPASS)):
            seite.add(self._ordner_gruppe())
        seite.add(self._andere_speicher_gruppe())
        if not self.eintraege:
            leer = Adw.PreferencesGroup(description=self.leck_status or tr("Keine Einträge"))
            seite.add(leer)
        q = Adw.PreferencesGroup(description=tr("2FA- und Passkey-Daten: 2FA Directory (2fa.directory) von 2factorauth. "
                                                "Lecks: Have I Been Pwned (nur 5 Zeichen des Hashes werden gesendet)."))
        seite.add(q)
        self.inhalt_scroll.set_child(seite)

    def _filter_setzen(self, schluessel: str):
        """Liste auf eine Ampel oder Befund-Art filtern (Klick in der Übersicht).
        EN: filter the list to one traffic light or finding type (click in the overview)."""
        schluessel_liste = [k for k, _ in FILTER]
        if schluessel not in schluessel_liste:
            return
        self.suche.set_text("")
        self.filter.set_selected(schluessel_liste.index(schluessel))
        self.liste.invalidate_filter()
        if self.split.get_collapsed():
            self.split.set_show_content(False)     # schmal: zur Liste wechseln

    def _dubletten_gruppe(self) -> Adw.PreferencesGroup:
        """Doppelte Einträge aufräumen: eindeutige gesammelt, der Rest zum Prüfen in der Liste.
        EN: clean up duplicates: unambiguous ones in bulk, the rest for review in the list."""
        g = Adw.PreferencesGroup(title=tr("Doppelte Einträge aufräumen"))
        eindeutig = [x for x in self._dubl_gruppen if abgleich.eindeutig(x)]
        rest = len(self._dubl_gruppen) - len(eindeutig)
        darf = (self.abgleich.darf_schreiben and self.profil.art in (ART_BITWARDEN, ART_KEEPASS))
        n_weg = sum(len(x) - 1 for x in eindeutig)
        r = Adw.ActionRow(title=ntr("{n} Konto eindeutig doppelt", "{n} Konten eindeutig doppelt",
                                    len(eindeutig)).format(n=len(eindeutig)),
                          subtitle=(tr("gleiche Seite, gleicher Benutzer, gleiches Passwort – {n} Einträge zu viel")
                                    .format(n=n_weg)) if darf else
                          tr("Zum Zusammenführen diesen Tresor unter „Andere Speicher“ als Haupttresor festlegen"))
        if eindeutig and darf:
            k = Gtk.Button(label=tr("Alle zusammenführen …"), valign=Gtk.Align.CENTER, sensitive=not self.abgleich.schreibt)
            k.connect("clicked", lambda *_: self.abgleich.dubletten_sammeln_fragen(eindeutig))
            r.add_suffix(k)
        g.add(r)
        r = Adw.ActionRow(title=ntr("{n} Konto zum Prüfen", "{n} Konten zum Prüfen", rest).format(n=rest),
                          subtitle=tr("verschiedene Passwörter, ohne Benutzer, Passkey oder Anhang – in der Liste "
                                      "je Konto ansehen und einzeln zusammenführen"),
                          activatable=True)
        r.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        r.connect("activated", lambda *_: self._filter_setzen("dublette"))
        g.add(r)
        return g

    def _ordner_gruppe(self) -> Adw.PreferencesGroup:
        """Ordner aufräumen: Vorschläge für Einträge ohne (oder nur mit Import-)Ordner, Regeln bearbeiten.
        EN: tidy folders: suggestions for entries without a folder (or only an import folder), edit rules."""
        g = Adw.PreferencesGroup(title=tr("Ordner aufräumen"))
        regeln, vor = self.abgleich.ordner_stand()
        ohne = sum(1 for e in self.eintraege if ordner.ohne_ordner(e) and not e.geteilt)
        darf = self.abgleich.darf_schreiben and self.profil.art in (ART_BITWARDEN, ART_KEEPASS)
        r = Adw.ActionRow(
            title=ntr("{n} Eintrag ohne Ordner", "{n} Einträge ohne Ordner", ohne).format(n=zahl(ohne)),
            subtitle=(ntr("{n} mit Vorschlag – Import-Ordner zählen als „ohne Ordner“",
                          "{n} mit Vorschlag – Import-Ordner zählen als „ohne Ordner“", len(vor))
                      .format(n=zahl(len(vor)))) if darf or self.demo else
            tr("Zum Einsortieren diesen Tresor unter „Andere Speicher“ als Haupttresor festlegen"))
        if vor:
            k = Gtk.Button(label=tr("Vorschläge …"), valign=Gtk.Align.CENTER)
            k.connect("clicked", lambda *_: self.abgleich.ordner_vorschlaege_zeigen())
            r.add_suffix(k)
        g.add(r)
        r = Adw.ActionRow(title=tr("Ordner-Regeln"),
                          subtitle=ntr("{n} Regel – eigene Ordner und Standorte fürs Heimnetz",
                                       "{n} Regeln – eigene Ordner und Standorte fürs Heimnetz",
                                       len(regeln)).format(n=len(regeln)))
        k = Gtk.Button(label=tr("Bearbeiten …"), valign=Gtk.Align.CENTER)
        k.connect("clicked", lambda *_: self.abgleich.ordner_regeln_bearbeiten())
        r.add_suffix(k)
        g.add(r)
        if darf:
            r = Adw.ActionRow(title=tr("Leere Ordner"),
                              subtitle=tr("Ordner ohne Einträge suchen und löschen, z. B. übrige Import-Ordner"))
            k = Gtk.Button(label=tr("Suchen …"), valign=Gtk.Align.CENTER)
            k.connect("clicked", lambda *_: self.abgleich.leere_ordner_zeigen())
            r.add_suffix(k)
            g.add(r)
        return g

    def _andere_speicher_gruppe(self) -> Adw.PreferencesGroup:
        """Kurzfassung des letzten Abgleichs mit Browsern/Schlüsselbund/KeePass; Klick öffnet die Seite.
        EN: summary of the last comparison with other stores; a click opens that page."""
        g = Adw.PreferencesGroup(title=ANDERE_SPEICHER)
        erg = self.abgleich.ergebnis
        if erg is None:
            r = Adw.ActionRow(title=tr("Noch nicht abgeglichen"),
                              subtitle=tr("Browser, Schlüsselbund und KeePass mit dem Tresor vergleichen"),
                              activatable=True)
            r.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            r.connect("activated", lambda *_: self.abgleich.zeigen())
            g.add(r)
            return g
        for kat, titel in abgleich.KATEGORIEN:
            if kat == abgleich.OHNE_ADRESSE:
                continue
            n = len(self.abgleich._sichtbar(kat))
            r = Adw.ActionRow(title=titel, activatable=True)
            r.add_prefix(punkt({abgleich.FEHLT: ROT, abgleich.NEUER: GELB,
                                abgleich.ABWEICHEND: GELB}.get(kat, GRUEN) if n else GRAU))
            r.add_suffix(Gtk.Label(label=str(n), css_classes=["title-3"] if n else ["dim-label"]))
            r.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            r.connect("activated", lambda *_: self.abgleich.zeigen())
            g.add(r)
        return g

    def _details_zeigen(self, e: Eintrag):
        self.inhalt_titel.set_title(e.name or tr("(ohne Namen)"))
        self.inhalt.set_title(e.name or tr("Eintrag"))
        self._auf_uebersicht = False
        self._zurueck_setzen()
        seite = Adw.PreferencesPage()

        kopf = Adw.PreferencesGroup()
        stufe = WICHTIG_TEXT[e.wichtigkeit]
        wichtigkeit = (tr("Wichtigkeit: {stufe} ({grund})").format(stufe=stufe, grund=e.wichtigkeit_grund)
                       if e.wichtigkeit_grund else tr("Wichtigkeit: {stufe}").format(stufe=stufe))
        status = textzeile(Adw.ActionRow, title=AMPEL_NAME.get(e.ampel, ""), subtitle=wichtigkeit)
        status.add_prefix(punkt(e.ampel, 16))
        kopf.add(status)
        seite.add(kopf)

        befunde = Adw.PreferencesGroup(title=tr("Befunde"))
        if not e.befunde:
            befunde.add(Adw.ActionRow(title=tr("Keine Auffälligkeiten")))
        for b in sorted(e.befunde, key=lambda b: {ROT: 0, GELB: 1, INFO: 2}.get(b.stufe, 3)):
            r = textzeile(Adw.ActionRow, title=b.text, title_lines=2)
            r.add_prefix(punkt(b.stufe if b.stufe != INFO else GRAU))
            if b.link:
                k = Gtk.Button(label=tr("Anleitung"), valign=Gtk.Align.CENTER, css_classes=["flat"])
                k.connect("clicked", lambda _k, url=b.link: self._oeffnen(url))
                r.add_suffix(k)
            befunde.add(r)
        seite.add(befunde)

        akt = Adw.PreferencesGroup(title=tr("Aktionen"))
        host = e.haupt_origin
        aendern = Adw.ButtonRow(title=tr("Passwort ändern"), start_icon_name="dialog-password-symbolic")
        aendern.set_sensitive(bool(host))
        aendern.connect("activated", lambda *_: self._passwort_aendern(e))
        akt.add(aendern)
        start = Adw.ButtonRow(title=tr("Startseite öffnen"), start_icon_name="web-browser-symbolic")
        start.set_sensitive(bool(host))
        start.connect("activated", lambda *_: self._oeffnen(f"https://{host}/"))
        akt.add(start)
        if (e.dubletten and self.abgleich.darf_schreiben
                and self.profil.art in (ART_BITWARDEN, ART_KEEPASS)):
            # Übersetzer: Knopf, führt doppelte Einträge (gleiche Seite, gleicher Benutzer) zusammen
            zus = Adw.ButtonRow(title=tr("Doppelte Einträge zusammenführen …"), start_icon_name="edit-copy-symbolic")
            zus.set_sensitive(not self.abgleich.schreibt)
            gruppe = self._gruppe_von.get(e.id, (None, None))[1]
            zus.connect("activated", lambda *_: (self.abgleich.gruppe_zusammenfuehren_fragen(gruppe) if gruppe
                                                 else self.abgleich.zusammenfuehren_fragen(e.dubletten[0])))
            akt.add(zus)
        if any(b.art == "2fa" for b in e.befunde) or e.id in self.profil.zweifa_extern:
            sw = Adw.SwitchRow(title=tr("2FA ist außerhalb des Tresors aktiv"),
                               subtitle=tr("z. B. per SMS oder eigener App – Hinweis ausblenden"),
                               active=e.id in self.profil.zweifa_extern)
            sw.connect("notify::active", lambda s, _p: self._zweifa_extern(e, s.get_active()))
            akt.add(sw)
        if host:
            adresse = f"https://{host}/.well-known/change-password"
            akt.set_description(tr("Öffnet {adresse} und legt ein neues Zufallspasswort für {sekunden} s in die "
                                   "Zwischenablage.").format(adresse=adresse, sekunden=LOESCHEN_NACH_S))
        else:
            akt.set_description(tr("Keine öffentliche Web-Adresse hinterlegt."))
        seite.add(akt)

        det = Adw.PreferencesGroup(title=tr("Details"))
        det.add(self._info(tr("Benutzer"), e.benutzer or "–"))
        for u in e.uris[:5]:
            det.add(self._info(tr("Adresse"), u))
        if e.pw_geaendert:
            tage = (datetime.now(timezone.utc) - (e.pw_geaendert if e.pw_geaendert.tzinfo
                                                   else e.pw_geaendert.replace(tzinfo=timezone.utc))).days
            det.add(self._info(tr("Passwort geändert"),
                               ntr("{datum:%d.%m.%Y} (vor {tage} Tag)", "{datum:%d.%m.%Y} (vor {tage} Tagen)",
                                   tage).format(datum=e.pw_geaendert, tage=tage)))
        if e.staerke is not None:
            det.add(self._info(tr("Stärke"), f"{pruefung.STAERKE_TEXT[e.staerke]} ({e.staerke}/4)"))
        # Übersetzer: „ja“/„nein“ = Wert in den Details (ist im Tresor hinterlegt oder nicht)
        det.add(self._info(tr("2FA im Tresor"), tr("TOTP hinterlegt") if e.hat_totp else tr("nein")))
        # Übersetzer: „ja“/„nein“ = Wert in den Details (ist im Tresor hinterlegt oder nicht)
        det.add(self._info(tr("Passkey im Tresor"), tr("ja") if e.hat_passkey else tr("nein")))
        seite.add(det)
        self.inhalt_scroll.set_child(seite)

    def _info(self, titel: str, wert: str) -> Adw.ActionRow:
        r = textzeile(Adw.ActionRow, title=titel, subtitle=wert, css_classes=["property"])
        r.set_subtitle_selectable(True)
        return r

    # ---------------------------------------------------------------- Aktionen
    def _oeffnen(self, url: str):
        if not url.startswith("https://"):
            return
        Gtk.UriLauncher.new(url).launch(self, None, None)

    def _passwort_aendern(self, e: Eintrag):
        host = e.haupt_origin
        if not host:
            return
        self.ablage.setzen(passwort.erzeugen(20))
        self._oeffnen(f"https://{host}/.well-known/change-password")
        t = toast_text(tr("Neues Passwort in der Zwischenablage – wird in {sekunden} s gelöscht. "
                               "Nach dem Ändern in Bitwarden speichern.").format(sekunden=LOESCHEN_NACH_S),
                      timeout=10)
        # Übersetzer: Knopf im Hinweis, öffnet die Startseite des Kontos
        t.set_button_label(tr("Startseite"))
        t.connect("button-clicked", lambda *_: self._oeffnen(f"https://{host}/"))
        self.toasts.add_toast(t)

    def _zweifa_extern(self, e: Eintrag, aktiv: bool):
        ids = set(self.profil.zweifa_extern)
        (ids.add if aktiv else ids.discard)(e.id)
        self.profil.zweifa_extern = sorted(ids)
        self.profil.speichern()
        # erst nach dem Signal neu aufbauen (der Schalter selbst wird dabei ersetzt)
        GLib.idle_add(_einmal, lambda _: self._neu_bewerten(), None)

    def _toast(self, text: str):
        self.toasts.add_toast(toast_text(text))
