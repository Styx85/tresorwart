"""Inhaltsseite „Andere Speicher“: Haupttresor, Nebenspeicher wählen und einstellen, einlesen,
Ergebnis zeigen und in den Haupttresor überführen.

Ergebnisse enthalten keine Klartext-Passwörter (nur Hashes) und werden beim Sperren verworfen.
Hauptpasswörter von Nebenspeichern werden nur für den einen Lese- bzw. Übernahmevorgang benutzt.
Zum Übernehmen wird der eine Zugang erst nach der Bestätigung frisch aus der Quelle gelesen,
gegen den Prüfwert vom Abgleich geprüft und gleich nach dem Schreiben wieder vergessen.
"""

from __future__ import annotations

import weakref
from datetime import date

from gi.repository import Adw, GLib, Gtk, Pango

from tresorwart import abgleich, aufloesen, aufraeumen, bereinigen, domains, fremdquellen, modell, ordner, pruefung, schreiben
from tresorwart.zeilen import textzeile, toast_text
from tresorwart.i18n import ntr, tr, zahl as zahl_text
from tresorwart.einstellungen import (ART_BITWARDEN, ART_KEEPASS, ARTEN_LOKAL, ARTEN_SCHREIBBAR, UMGANG_LOESCHEN, UMGANG_MARKIEREN,
                                      Allgemein, Profil)
from tresorwart.modell import GELB, GRAU, GRUEN, ROT

# Seitentitel; fenster.py/Abgleich erkennen die offene Seite an diesem (übersetzten) Titel
SEITENTITEL = tr("Andere Speicher")

QUELL_ICON = {"firefox": "web-browser-symbolic", "chromium": "web-browser-symbolic",
              "schluesselbund": "dialog-password-symbolic", "keepass": "folder-documents-symbolic",
              "bitwarden": "security-high-symbolic"}

KAT_AMPEL = {abgleich.FEHLT: ROT, abgleich.NEUER: GELB, abgleich.ABWEICHEND: GELB,
             abgleich.GLEICH: GRUEN, abgleich.OHNE_ADRESSE: GRAU}
KAT_HILFE = {
    abgleich.FEHLT: tr("Nur anderswo gespeichert – in den Haupttresor übernehmen."),
    abgleich.NEUER: tr("Anderswo jünger: vermutlich zuletzt dort geändert, Tresor veraltet."),
    abgleich.ABWEICHEND: tr("Anderswo älter: dort vermutlich veraltet – kann später weg."),
    abgleich.GLEICH: tr("Steht so im Tresor – der Nebenspeicher braucht es nicht mehr."),
    abgleich.OHNE_ADRESSE: tr("Programm- oder Netzwerkpasswörter ohne Webseite."),
}
# Kategorien mit Häkchen und Sammel-Knopf (abweichend = älter: nur einzeln, mit Warnung)
# EN: categories with checkboxes and bulk button (differing = older: one at a time, with warning)
SAMMEL_KATEGORIEN = (abgleich.FEHLT, abgleich.NEUER)


def eintrag_merkmale(e, behalten=None) -> str:
    """„Name · Benutzer · Notizen · Einmalcode …“ – was ein Eintrag mitbringt (ohne Inhalte).
    EN: what an entry carries (no contents)."""
    teile = [e.name or tr("(ohne Namen)"), e.benutzer or tr("(ohne Benutzer)")]
    if behalten is not None and e is not behalten:
        teile.append(tr("gleiches Passwort") if e.pw_sha1 == behalten.pw_sha1 else tr("anderes Passwort"))
    for da, text in ((e.hat_notizen, tr("Notizen")), (e.hat_totp, tr("Einmalcode")), (e.hat_felder, tr("eigene Felder")),
                     (e.hat_passkey, tr("Passkey")), (e.hat_anhang, tr("Anhang"))):
        if da:
            teile.append(text)
    if e.pw_geaendert:
        teile.append(tr("geändert {datum:%d.%m.%Y}").format(datum=e.pw_geaendert))
    return " · ".join(teile)


# Warum ein Zugang nach dem Aufräumen übrig ist (Dialog „Speicher auflösen“)
_REST_GRUND = {
    aufraeumen.IGNORIERT: tr("ignoriert"), aufraeumen.OHNE_ADRESSE: tr("ohne Webadresse"),
    aufraeumen.MEHRDEUTIG: tr("neuer, im Haupttresor mehrfach oder geteilt"),
    aufraeumen.UEBERHOLT: tr("ein anderer Speicher hat ein jüngeres Passwort"),
    aufraeumen.NUR_IMPORT: tr("vielleicht neuer, Datum unsicher"), aufraeumen.GESCHUETZT: tr("geschützt"),
    aufraeumen.MIT_BEIWERK: tr("die Notiz dazu fehlt im Haupttresor"),
    aufraeumen.UNKLAR: tr("nicht eindeutig (Adresse, Benutzer oder Datum)"), "veraltet": tr("veraltet, der Haupttresor hat ein jüngeres Passwort"),
}


def _beim_schliessen_freigeben(dlg: Adw.Dialog):
    """Inhalt eines geschlossenen Dialogs loslassen: seine Rückrufe halten ihn sonst samt Einträgen im Speicher.
    EN: drop the content of a closed dialog, its callbacks would keep it (and the entries) alive."""
    def zu(d):
        from tresorwart.fenster import felder_leeren
        kind = d.get_child()
        if kind is not None:
            felder_leeren(kind)
        GLib.idle_add(lambda: (d.set_child(None), False)[1])
    dlg.connect("closed", zu)


class AbgleichSeite:
    def __init__(self, fenster):
        self.f = fenster
        self.quellen: list[fremdquellen.Quelle] | None = None
        self.aktiv: dict[str, bool] = {}
        self.fehler: dict[str, str] = {}
        self.hauptpw_noetig: set[str] = set()
        self.ergebnis: abgleich.Ergebnis | None = None
        self.lecks: dict[str, int | None] | None = None
        self.laeuft = False
        self._abbruch: fremdquellen.Abbruch | None = None
        self._hp_felder: dict[str, Adw.PasswordEntryRow] = {}
        self.allgemein = Allgemein.laden(fluechtig=fenster.demo)   # Demo schreibt nie Einstellungen
        self.ignorierte_zeigen = False
        self.mit_hp: set[str] = set()          # Quellen, die beim Einlesen ein Hauptpasswort brauchten
        self.ziel: schreiben.Ziel | None = None
        self.schreibt = False
        self._aktion_abbruch: fremdquellen.Abbruch | None = None
        self._ign_werte: dict[str, str] = {}    # Fund-Text → Prüfwert, bis zum Sperren
        self._gen = 0                           # zählt Sperren/Kontowechsel – ältere Ergebnisse verwerfen
        self.bereinigt: list[bereinigen.Bereinigt] = []   # für Rückgängig (Sicherungen im RAM)
        self.geblieben: set[tuple[str, str]] = set()    # nach strenger Prüfung nicht gelöscht
        self.gelesen: set[str] = set()                  # Quellen, die der letzte Abgleich ohne Fehler gelesen hat
        self._aufgeloest: dict[str, list[tuple]] = {}   # Quelle → [(Bereinigt, rueck)]: Rückgängig bis zum Sperren
        self._reste: dict[tuple[str, str], str] = {}    # beim Auflösen schon übernommen: (Quelle, ref) → neuer Eintrag
        self._da: tuple = (None, set())                 # Merker für _ziele
        self._seite: Adw.PreferencesPage | None = None  # zuletzt gezeigte Seite (Rollposition)
        self._stand = 0.0                               # gewünschte Rollposition, bis sie gesetzt ist
        self._offen: dict[str, bool] = {}               # Aufräumen: Speicher auf- oder zugeklappt
        self.auswahl: dict[int, abgleich.Fund] = {}     # angehakte Funde (id → Fund) für Sammel-Übernahme
        self._sammel_knoepfe: dict[str, Gtk.Button] = {}
        fremdquellen.reste_entfernen()

    @property
    def ist_haupttresor(self) -> bool:
        return bool(self.allgemein.haupttresor) and self.allgemein.haupttresor == self.f.profil.name

    @property
    def darf_schreiben(self) -> bool:
        # Nicht schreiben, solange Einträge fehlen, die sich nicht lesen ließen (sonst gälten sie als „fehlt“)
        # EN: no writing while unreadable entries are missing (they would count as "missing")
        return (self.ist_haupttresor and not self.f.demo and self.f.profil.art in ARTEN_SCHREIBBAR
                and not self.f._uebersprungen)

    def _haupttresor_setzen(self):
        self.allgemein.haupttresor = self.f.profil.name
        self.allgemein.speichern()
        self.zeigen()

    def _quellen_finden(self):
        alt = dict(self.aktiv)
        konten = [] if self.f.demo else fremdquellen.konten_quellen(ausser=self.f.profil.name)
        from tresorwart.lokaler_tresor import ist_selber_speicher
        # der geöffnete Browser/Schlüsselbund ist selbst der Tresor – nie zugleich Nebenspeicher
        # Vorführung: nie die echten Browser und Schlüsselbünde dieses Rechners anbieten
        gefunden = [q for q in ([] if self.f.demo else fremdquellen.finden()) if not ist_selber_speicher(q, self.f.profil)]
        # KeePass-Konten vor dem Schlüsselbund
        self.quellen = [q for q in gefunden if q.art != "schluesselbund"] + konten + \
            [q for q in gefunden if q.art == "schluesselbund"]
        self.aktiv = {q.schluessel: alt.get(q.schluessel, True) for q in self.quellen}

    def _quell_zeile(self, q: fremdquellen.Quelle) -> Adw.ActionRow:
        r = textzeile(Adw.ActionRow, title=q.name, subtitle=self.fehler.get(q.schluessel, ""))
        r.add_prefix(Gtk.Image(icon_name=QUELL_ICON.get(q.art, "folder-symbolic")))
        an = Gtk.Switch(active=self.aktiv.get(q.schluessel, True), valign=Gtk.Align.CENTER,
                        tooltip_text=tr("Beim Abgleich einlesen"))
        an.connect("notify::active", lambda s, _p, k=q.schluessel: self.aktiv.__setitem__(k, s.get_active()))
        r.add_suffix(an)
        r.set_activatable_widget(an)
        return r

    def verwerfen(self):
        """Beim Sperren: alles vergessen und einen laufenden Lesevorgang abbrechen (Schlüsselbund-
        Abfrage schließen, Firefox-Prozess beenden). „läuft“ bleibt gesetzt, bis der alte Faden
        wirklich fertig ist – so starten nie zwei Lesevorgänge gleichzeitig."""
        if self._abbruch is not None:
            self._abbruch.abbrechen()
        self._gen += 1
        self._ign_werte = {}
        if self._aktion_abbruch is not None:
            self._aktion_abbruch.abbrechen()
        if self.ziel is not None:
            self.ziel.leeren()       # „Rückgängig“-Stände (enthalten Passwörter) vergessen
            self.ziel = None
        self.mit_hp.clear()
        for b in self.bereinigt:
            b.vergessen()
        self.bereinigt.clear()
        self.quellen = None          # beim nächsten Zeigen neu suchen (anderes Konto → andere Nebenspeicher)
        self.ergebnis = None
        self.geblieben.clear()
        self.gelesen.clear()
        self._reste.clear()
        self._aufgeloest.clear()
        self._offen.clear()
        self._da = (None, set())
        self._seite, self._stand = None, 0.0     # die Seite hält sonst Namen und Adressen im Speicher
        self.auswahl.clear()
        self.lecks = None
        self.fehler.clear()
        self.hauptpw_noetig.clear()
        for feld in self._hp_felder.values():
            feld.set_text("")
        self._hp_felder.clear()

    # ------------------------------------------------------------------ Aufbau
    def zeigen(self):
        f = self.f
        # nach einem Schritt an derselben Stelle bleiben – EN: keep the scroll position after a step
        if self._seite is None or f.inhalt_titel.get_title() != SEITENTITEL:
            self._stand = 0.0
        elif not self._stand:                    # sonst: letzte Seite war noch gar nicht angeordnet
            self._stand = _roller(self._seite).get_value()
        f.inhalt_titel.set_title(SEITENTITEL)
        f.inhalt.set_title(SEITENTITEL)
        f._auf_uebersicht = False
        f._zurueck_setzen()
        if f.liste.get_selected_row() is not None:
            f.ausgewaehlt = None
            f.liste.unselect_all()
        if self.quellen is None:
            self._quellen_finden()
        seite = Adw.PreferencesPage()

        # Übersetzer: Gruppenüberschrift – der Tresor, in den alles zusammengeführt wird
        h = Adw.PreferencesGroup(title=tr("Haupttresor"))
        if self.ist_haupttresor:
            r = textzeile(Adw.ActionRow, title=tr("{konto} ist der Haupttresor").format(konto=self.f.profil.titel),
                              subtitle=tr("Fundstellen aus den Nebenspeichern lassen sich hierher überführen. "
                                          "Vor jedem Schreiben kommt eine Vorschau; Rückgängig geht bis zum Sperren."))
            r.add_prefix(_punkt(GRUEN))
            h.add(r)
        else:
            andere = self.allgemein.haupttresor
            if andere and not Profil.pfad(andere).exists():
                andere = ""
            r = textzeile(Adw.ActionRow, title=tr("Dieses Konto ist nicht der Haupttresor"),
                              subtitle=tr("Haupttresor ist zurzeit „{konto}“.").format(konto=Profil.laden(andere).titel) if andere
                              else tr("Noch kein Haupttresor festgelegt – nur Abgleich, kein Überführen."))
            r.add_prefix(_punkt(GRAU))
            if self.f.profil.art in ARTEN_SCHREIBBAR and not self.f.demo:
                k = Gtk.Button(label=tr("Als Haupttresor festlegen"), valign=Gtk.Align.CENTER)
                k.connect("clicked", lambda *_: self._haupttresor_setzen())
                r.add_suffix(k)
            h.add(r)
        h.set_description(tr("Haupttresor kann jedes Konto sein: Bitwarden/Vaultwarden, eine KeePass-Datei, ein "
                             "Firefox- oder Chrome/Chromium-Profil oder der GNOME-Schlüsselbund (unter „Konto "
                             "hinzufügen“ einrichten). Browser speichern nur Adresse, Benutzer und Passwort."))
        seite.add(h)

        g = Adw.PreferencesGroup(
            title=tr("Nebenspeicher"),
            description=tr("Werden nur gelesen und mit dem Tresor verglichen; Passwörter werden dabei "
                           "sofort zu Prüfwerten. Übernehmen und Aufräumen geht danach unten je Speicher."))
        knopf_neu = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text=tr("Speicher neu suchen"),
                               css_classes=["flat"], valign=Gtk.Align.CENTER)
        knopf_neu.connect("clicked", lambda *_: (self._quellen_finden(), self.zeigen()))
        g.set_header_suffix(knopf_neu)
        self._hp_felder.clear()
        for q in self.quellen:
            g.add(self._quell_zeile(q))
            if q.schluessel in self.hauptpw_noetig:
                hp = Adw.PasswordEntryRow(use_markup=False)
                hp.set_title(tr("Hauptpasswort für {quelle}").format(quelle=q.name))
                hp.connect("entry-activated", lambda *_: self.einlesen())
                self._hp_felder[q.schluessel] = hp
                g.add(hp)
        if self.schreibt:
            g.add(Adw.ActionRow(title=tr("Schreibe in den Haupttresor …")))
        knopf = Adw.ButtonRow(title=tr("Einlesen und abgleichen"), start_icon_name="emblem-synchronizing-symbolic")
        knopf.add_css_class("suggested-action")
        knopf.set_sensitive(not self.laeuft and bool(self.f.eintraege))
        knopf.connect("activated", lambda *_: self.einlesen())
        g.add(knopf)
        if self.laeuft:
            g.add(Adw.ActionRow(title=tr("Lese …"), subtitle=tr("Der Schlüsselbund fragt eventuell nach dem Passwort.")))
        seite.add(g)

        if self.ergebnis is not None:
            self._ergebnis_zeigen(seite)
        self.f.inhalt_scroll.set_child(seite)
        self._seite = seite
        if self._stand:
            # nur schwach halten: Seite → Roller → Funktion → Seite wäre ein Kreis, den Python nicht auflöst
            # EN: weak reference only, otherwise page → scroller → closure → page is never freed
            schwach = weakref.ref(seite)

            def angeordnet(adj):                 # erst danach ist die Seite hoch genug
                if schwach() is self._seite and self._stand and adj.get_upper() > adj.get_page_size() > 0:
                    stand, self._stand = self._stand, 0.0
                    adj.set_value(stand)
            _roller(seite).connect("changed", angeordnet)
        self.f.split.set_show_content(True)

    # --- Sammel-Übernahme: angehakte oder alle Funde einer Kategorie
    def _sammelbar(self, fund: abgleich.Fund) -> bool:
        if not (self.darf_schreiben and fund.fundstellen and fund.kategorie in SAMMEL_KATEGORIEN):
            return False
        return fund.kategorie == abgleich.FEHLT or (fund.datum_belegt and not fund.nur_einzeln and len(self._ziele(fund)) == 1)

    def _ziele(self, fund: abgleich.Fund) -> list[str]:
        """Passende Einträge, die es noch gibt (nach dem Zusammenführen liegen manche im Papierkorb)."""
        es = self.f.eintraege
        if self._da[0] is not es:
            self._da = (es, {e.id for e in es})
        return [i for i in fund.tresor_ids if i in self._da[1]]

    def _sammel_kopf(self, kat: str, funde: list[abgleich.Fund]) -> Gtk.Widget:
        box = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        alle = [f for f in funde if self._sammelbar(f) and not self._ignoriert(f)]
        gew = Gtk.Button(css_classes=["flat"], valign=Gtk.Align.CENTER)
        gew.connect("clicked", lambda *_: self._sammeln(kat, [f for f in self.auswahl.values() if f.kategorie == kat]))
        self._sammel_knoepfe[kat] = gew
        self._sammel_knoepfe_setzen(kat)
        box.append(gew)
        if len(alle) > 1:
            # Übersetzer: Knopf über der Liste; bei „neuer“ werden die Passwörter im Haupttresor ersetzt
            text = (tr("Alle übernehmen ({anzahl})") if kat == abgleich.FEHLT
                    else tr("Alle neueren übernehmen ({anzahl})")).format(anzahl=len(alle))
            k = Gtk.Button(label=text, css_classes=["flat"], valign=Gtk.Align.CENTER, sensitive=not self.schreibt)
            k.connect("clicked", lambda *_, a=alle: self._sammeln(kat, a))
            box.append(k)
        return box

    def _sammel_knoepfe_setzen(self, kat: str):
        k = self._sammel_knoepfe.get(kat)
        if k is None:
            return
        n = sum(1 for f in self.auswahl.values() if f.kategorie == kat)
        k.set_label(tr("Ausgewählte übernehmen ({anzahl})").format(anzahl=n))
        k.set_visible(n > 0)
        k.set_sensitive(not self.schreibt)

    def _haken(self, fund: abgleich.Fund, an: bool):
        if an:
            self.auswahl[id(fund)] = fund
        else:
            self.auswahl.pop(id(fund), None)
        self._sammel_knoepfe_setzen(fund.kategorie)

    def _sammeln(self, kat: str, funde: list[abgleich.Fund]):
        funde = [f for f in funde if self._sammelbar(f) and not self._ignoriert(f)]
        if not funde:
            return
        if kat == abgleich.FEHLT:
            self.uebernehmen_fragen(funde)
        elif len(funde) == 1:
            self.ersetzen_fragen(funde[0])
        else:
            self.ersetzen_mehrere_fragen(funde)

    def _zeile(self, fund: abgleich.Fund) -> Adw.ActionRow:
        teile = [fund.benutzer or tr("(ohne Benutzer)"), ", ".join(fund.quellen)]
        if fund.geaendert:
            teile.append(tr("geändert {datum:%d.%m.%Y}").format(datum=fund.geaendert))
        r = textzeile(Adw.ActionRow, title=fund.anzeige, subtitle=" · ".join(teile), subtitle_lines=2)
        if self._sammelbar(fund):
            # Übersetzer: Kurzhilfe am Häkchen vor einem Fund
            h = Gtk.CheckButton(active=id(fund) in self.auswahl, valign=Gtk.Align.CENTER,
                                tooltip_text=tr("Für „Ausgewählte übernehmen“ vormerken"))
            h.connect("toggled", lambda b: self._haken(fund, b.get_active()))
            r.add_prefix(h)
        r.add_prefix(_punkt(KAT_AMPEL[fund.kategorie]))
        hinweise = []
        anzahl = (self.lecks or {}).get(fund.pw_sha1) if fund.pw_sha1 else None
        if anzahl:
            hinweise.append((tr("im Datenleck"), "error"))
        if fund.staerke is not None and fund.staerke <= 1:
            hinweise.append((pruefung.STAERKE_TEXT[fund.staerke], "warning"))
        for text, klasse in hinweise:
            r.add_suffix(Gtk.Label(label=text, css_classes=["caption", klasse], valign=Gtk.Align.CENTER))
        if fund.tresor_ids:
            k = Gtk.Button(icon_name="go-next-symbolic", tooltip_text=tr("Im Tresor zeigen"),
                           valign=Gtk.Align.CENTER, css_classes=["flat"])
            k.connect("clicked", lambda *_: self.f.eintrag_zeigen((self._ziele(fund) or fund.tresor_ids)[0]))
            r.add_suffix(k)
        if self.darf_schreiben and fund.fundstellen:
            if fund.kategorie == abgleich.FEHLT:
                # Übersetzer: Knopf, übernimmt den Zugang in den Haupttresor
                k = Gtk.Button(label=tr("Übernehmen"), valign=Gtk.Align.CENTER,
                               tooltip_text=tr("Als neuen Eintrag in den Haupttresor übernehmen"))
                k.connect("clicked", lambda *_: self.uebernehmen_fragen([fund]))
                k.set_sensitive(not self.schreibt)
                r.add_suffix(k)
            elif fund.kategorie in (abgleich.NEUER, abgleich.ABWEICHEND):
                k = Gtk.Button(label=tr("Passwort übernehmen"), valign=Gtk.Align.CENTER)
                if len(self._ziele(fund)) == 1:
                    k.set_tooltip_text(tr("Passwort im Haupttresor durch dieses ersetzen (das alte kommt in den Verlauf)"))
                    k.connect("clicked", lambda *_: self.ersetzen_fragen(fund))
                    k.set_sensitive(not self.schreibt)
                else:
                    k.set_tooltip_text(tr("Mehrere passende Einträge – erst die Dubletten zusammenführen"))
                    k.set_sensitive(False)
                r.add_suffix(k)
        if self.darf_schreiben and fund.fundstellen and fund.andere_adresse:
            k = Gtk.Button(icon_name="list-add-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                           tooltip_text=tr("Andere Adresse als im Haupttresor: als neuen Eintrag übernehmen"))
            k.connect("clicked", lambda *_: self.uebernehmen_fragen([fund]))
            k.set_sensitive(not self.schreibt)
            r.add_suffix(k)
        if fund.kategorie in (abgleich.FEHLT, abgleich.NEUER, abgleich.ABWEICHEND):
            ign = self._ignoriert(fund)
            k = Gtk.Button(icon_name="view-reveal-symbolic" if ign else "view-conceal-symbolic",
                           tooltip_text=tr("Wieder anzeigen") if ign else tr("Ignorieren (ausblenden)"),
                           valign=Gtk.Align.CENTER, css_classes=["flat"])
            k.connect("clicked", lambda *_: self._ignorieren(fund, not ign))
            r.add_suffix(k)
        return r

    def _ign(self, fund: abgleich.Fund) -> str:
        return self.allgemein.ignorier_schluessel(fund.ignorier_text)

    def _ignoriert(self, fund: abgleich.Fund) -> bool:
        liste = self.allgemein.ignoriert
        if not liste:
            return False
        for t in fund.ignorier_texte:
            if t not in self._ign_werte:         # sonst je Fund und Seitenaufbau dreimal die Schlüsseldatei lesen
                self._ign_werte[t] = self.allgemein.ignorier_schluessel(t)
        return any(self._ign_werte[t] in liste for t in fund.ignorier_texte)

    def _spaeter_zeigen(self):
        """Seite erst nach dem laufenden Signal neu aufbauen (der auslösende Knopf wird ersetzt)."""
        GLib.idle_add(lambda: (self.zeigen() if self.f.inhalt_titel.get_title() == SEITENTITEL else None,
                               False)[1])

    def _ignorieren(self, fund: abgleich.Fund, an: bool):
        alle = {self.allgemein.ignorier_schluessel(t) for t in fund.ignorier_texte}
        ids = [i for i in self.allgemein.ignoriert if i not in alle]
        if an:
            ids.append(self._ign(fund))
        self.allgemein.ignoriert = ids
        self.allgemein.speichern()
        if an:
            self.auswahl.pop(id(fund), None)      # ausgeblendet = nicht mehr vorgemerkt
        self._spaeter_zeigen()

    def _sichtbar(self, kat: str) -> list[abgleich.Fund]:
        funde = self.ergebnis.von(kat)
        if self.ignorierte_zeigen or kat in (abgleich.GLEICH, abgleich.OHNE_ADRESSE):
            return funde
        return [f for f in funde if not self._ignoriert(f)]

    def _anzahl_ignoriert(self) -> int:
        return sum(1 for f in self.ergebnis.funde
                   if f.kategorie in (abgleich.FEHLT, abgleich.NEUER, abgleich.ABWEICHEND)
                   and self._ignoriert(f))

    def _ergebnis_zeigen(self, seite: Adw.PreferencesPage):
        erg = self.ergebnis
        # Übersetzer: Überschrift, Ergebnis des Abgleichs
        zahlen = Adw.PreferencesGroup(title=tr("Ergebnis"))
        for kat, titel in abgleich.KATEGORIEN:
            n = len(self._sichtbar(kat))
            if kat == abgleich.OHNE_ADRESSE and not n:
                continue
            r = Adw.ActionRow(title=titel, subtitle=KAT_HILFE[kat])
            r.add_prefix(_punkt(KAT_AMPEL[kat]))
            r.add_suffix(Gtk.Label(label=str(n), css_classes=["title-3"] if n else ["dim-label"]))
            zahlen.add(r)
        r = Adw.ActionRow(title=tr("Dubletten im Tresor"), subtitle=tr("gleiche Seite, gleicher Benutzer, mehrere Einträge"))
        r.add_prefix(_punkt(GELB if erg.dubletten else GRUEN))
        r.add_suffix(Gtk.Label(label=str(len(erg.dubletten)),
                               css_classes=["title-3"] if erg.dubletten else ["dim-label"]))
        zahlen.add(r)
        n_ign = self._anzahl_ignoriert()
        if n_ign:
            r = Adw.SwitchRow(title=ntr("{n} ignorierten Fall anzeigen", "{n} ignorierte Fälle anzeigen", n_ign).format(n=n_ign), active=self.ignorierte_zeigen)
            r.connect("notify::active", lambda s, _p: (setattr(self, "ignorierte_zeigen", s.get_active()),
                                                        self._spaeter_zeigen()))
            zahlen.add(r)
        if self.lecks is None:
            zahlen.set_description(tr("Prüfe Datenlecks …"))
        seite.add(zahlen)
        if self.darf_schreiben:
            self._aufraeumen_gruppe(seite)

        for kat, titel in abgleich.KATEGORIEN:
            funde = self._sichtbar(kat)
            if not funde:
                continue
            g = Adw.PreferencesGroup(title=f"{titel} ({len(funde)})")
            if kat in SAMMEL_KATEGORIEN and self.darf_schreiben:
                g.set_header_suffix(self._sammel_kopf(kat, funde))
            if kat in (abgleich.GLEICH, abgleich.OHNE_ADRESSE):
                # Übersetzer: aufklappbare Zeile, zeigt die einzelnen Fundstellen
                exp = Adw.ExpanderRow(title=tr("Anzeigen"), subtitle=KAT_HILFE[kat])
                for fund in funde:
                    exp.add_row(self._zeile(fund))
                g.add(exp)
            else:
                for fund in funde:
                    g.add(self._zeile(fund))
            seite.add(g)

        if erg.dubletten:
            g = Adw.PreferencesGroup(title=tr("Dubletten im Tresor ({anzahl})").format(anzahl=len(erg.dubletten)))
            for d in erg.dubletten:
                benutzer = d.benutzer or tr("(ohne Benutzer)")
                n_e = len(d.tresor_ids)
                eintraege = ntr("{n} Eintrag", "{n} Einträge", n_e).format(n=n_e)
                r = textzeile(Adw.ActionRow, title=d.domain,
                                  subtitle=f"{benutzer} · {eintraege} · "
                                           + (tr("gleiches Passwort") if d.gleiches_passwort
                                              else tr("verschiedene Passwörter")))
                r.add_prefix(_punkt(GELB))
                if self.darf_schreiben and self.f.profil.art in (ART_BITWARDEN, ART_KEEPASS):
                    # Übersetzer: Knopf, führt Dubletten zu einem Eintrag zusammen
                    m = Gtk.Button(label=tr("Zusammenführen"), valign=Gtk.Align.CENTER, sensitive=not self.schreibt,
                                   tooltip_text=tr("Zu einem Eintrag zusammenführen, die übrigen in den Papierkorb"))
                    m.connect("clicked", lambda *_, d=d: self.zusammenfuehren_fragen(d))
                    r.add_suffix(m)
                k = Gtk.Button(icon_name="go-next-symbolic", tooltip_text=tr("Im Tresor zeigen"),
                               valign=Gtk.Align.CENTER, css_classes=["flat"])
                k.connect("clicked", lambda *_, i=d.tresor_ids[0]: self.f.eintrag_zeigen(i))
                r.add_suffix(k)
                g.add(r)
            seite.add(g)
        if erg.ohne_passwort:
            seite.add(Adw.PreferencesGroup(description=ntr(
                "{n} Fundstelle ohne Passwort übergangen.", "{n} Fundstellen ohne Passwort übergangen.",
                erg.ohne_passwort).format(n=erg.ohne_passwort)))

    # ------------------------------------------------------------------ Lesen
    def einlesen(self):
        if self.laeuft or not self.f.eintraege:
            return
        if self.f._uebersprungen:
            self.f._toast(tr("Abgleich nicht möglich: Einträge des Tresors ließen sich nicht lesen"))
            return
        gewaehlt = [q for q in self.quellen or [] if self.aktiv.get(q.schluessel)]
        if not gewaehlt:
            self.f._toast(tr("Keine Quelle gewählt"))
            return
        hauptpw = {k: feld.get_text() for k, feld in self._hp_felder.items()}
        self.mit_hp |= {k for k, v in hauptpw.items() if v}
        self.mit_hp |= {q.schluessel for q in gewaehlt if q.art in ("keepass", "bitwarden")
                        and not q.extra.get("schluesseldatei")}
        for feld in self._hp_felder.values():
            feld.set_text("")
        from tresorwart.fenster import im_hintergrund
        gen = self._gen                    # nur Sperren/Kontowechsel verwirft das Ergebnis
        stand = self.f.eintraege
        staerke_fn = self.f.staerke_fn
        abbruch = self._abbruch = fremdquellen.Abbruch()
        self.laeuft = True
        self.zeigen()

        def arbeit():
            fremd, fehler, hp_noetig = [], {}, set()
            for q in gewaehlt:
                if abbruch.abgebrochen:
                    break
                try:
                    fremd += q.lesen(staerke_fn, hauptpw.pop(q.schluessel, None), abbruch)
                except fremdquellen.HauptpasswortNoetig as e:
                    hp_noetig.add(q.schluessel)
                    fehler[q.schluessel] = str(e)
                except fremdquellen.QuelleFehler as e:
                    fehler[q.schluessel] = str(e)
                except Exception as e:  # noqa: BLE001 – Meldung statt Absturz
                    fehler[q.schluessel] = tr("nicht lesbar ({fehler})").format(fehler=type(e).__name__)
            hauptpw.clear()
            if abbruch.abgebrochen:
                return None
            zaehl = {}
            for fe in fremd:
                zaehl[fe.quelle] = zaehl.get(fe.quelle, 0) + 1
            return abgleich.abgleichen(stand, fremd), fehler, hp_noetig, zaehl, fremd

        def ende():
            if self._abbruch is abbruch:
                self._abbruch = None
                self.laeuft = False

        def sichtbar() -> bool:
            return self.f.inhalt_titel.get_title() == SEITENTITEL and self.f.bw.entsperrt

        def fertig(erg):
            nonlocal stand
            if gen == self._gen and erg is not None and stand is not self.f.eintraege and self.f.eintraege:
                # Tresor inzwischen neu eingelesen: mit den neuen Einträgen vergleichen
                # EN: vault was reloaded meanwhile: compare against the new entries
                stand = neu = self.f.eintraege
                im_hintergrund(lambda: (abgleich.abgleichen(neu, erg[-1]), *erg[1:]), fertig, fehlgeschlagen)
                return
            ende()
            if gen != self._gen or erg is None:
                if sichtbar():
                    self.zeigen()
                return
            self.ergebnis, self.fehler, self.hauptpw_noetig, zaehl, _fremd = erg
            self.geblieben.clear()
            self.gelesen = {q.schluessel for q in gewaehlt if q.schluessel not in self.fehler}
            self.auswahl.clear()
            for q in gewaehlt:
                if q.schluessel not in self.fehler:
                    hinweis = q.extra.get("hinweis")
                    n = zaehl.get(q.name, 0)
                    self.fehler[q.schluessel] = (
                        ntr("{n} Zugang gelesen, {hinweis}", "{n} Zugänge gelesen, {hinweis}", n).format(
                            n=n, hinweis=hinweis) if hinweis
                        else ntr("{n} Zugang gelesen", "{n} Zugänge gelesen", n).format(n=n))
            self.lecks = None
            if sichtbar():
                self.zeigen()
            elif self.f._auf_uebersicht and self.f.ausgewaehlt is None and self.f.bw.entsperrt:
                self.f._uebersicht_zeigen()      # Zusammenfassung „Andere Speicher“ aktualisieren
            hashes = [fu.pw_sha1 for fu in self.ergebnis.funde if fu.pw_sha1]
            ergebnis = self.ergebnis
            halt = self.f.hibp.halt
            im_hintergrund(lambda: self.f.hibp.pruefe(hashes, halt),
                           lambda lecks: lecks_da(lecks) if self.ergebnis is ergebnis else None, lambda _e: None)

        def lecks_da(lecks):
            if gen != self._gen or lecks is None:
                return
            self.lecks = lecks
            if sichtbar():
                self.zeigen()

        def fehlgeschlagen(e):
            ende()
            if gen != self._gen:
                return
            self.f._toast(tr("Abgleich fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
            if sichtbar():
                self.zeigen()

        im_hintergrund(arbeit, fertig, fehlgeschlagen)


    # ------------------------------------------------------------------ Schreiben
    def _quelle(self, schluessel: str) -> fremdquellen.Quelle | None:
        return next((q for q in self.quellen or [] if q.schluessel == schluessel), None)

    def _fundstelle(self, fund: abgleich.Fund):
        for k, ref in fund.fundstellen:
            q = self._quelle(k)
            if q is not None:
                return q, ref
        return None, None

    def _ziel(self) -> schreiben.Ziel:
        """Nur im Hauptfaden aufrufen (nach dem Sperren nie ein neues Ziel im Hintergrund)."""
        if self.ziel is None:
            self.ziel = schreiben.ziel_fuer(self.f.bw)
        self.ziel.eintraege_erwartet = bool(self.f.eintraege)
        return self.ziel

    def _gueltig(self, gen: int) -> bool:
        return gen == self._gen and self.f.bw.entsperrt

    def _bestaetigen(self, titel: str, text: str, pw_quellen: list[fremdquellen.Quelle], los, knopf: str,
                     fehlertext: str = "", extra: Gtk.Widget | None = None, loescht: bool = False):
        """Vorschau + Bestätigung; fragt bei Bedarf die Hauptpasswörter der Nebenspeicher ab."""
        d = Adw.AlertDialog(heading=titel, body=(fehlertext + "\n\n" if fehlertext else "") + text)
        d.add_response("abbrechen", tr("Abbrechen"))
        d.add_response("los", knopf)
        d.set_response_appearance("los", Adw.ResponseAppearance.DESTRUCTIVE if loescht
                                  else Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("abbrechen" if loescht else "los")
        d.set_close_response("abbrechen")
        felder = {}
        if pw_quellen:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            if extra is not None:
                box.append(extra)
            box.append(Gtk.Label(label=tr("Hauptpasswort für:"), xalign=0, css_classes=["caption-heading"]))
            liste = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
            box.append(liste)
            for q in pw_quellen:
                e = Adw.PasswordEntryRow(use_markup=False)
                e.set_title(q.name)
                e.connect("entry-activated", lambda *_: (d.emit("response", "los"), d.force_close()))
                felder[q.schluessel] = e
                liste.append(e)
            d.set_extra_child(box)
        elif extra is not None:
            d.set_extra_child(extra)
        gen = self._gen
        erledigt = []

        def antwort(_d, r):
            if erledigt:                     # Enter + Schließen: nur einmal
                return
            erledigt.append(r)
            pws = {k: e.get_text() for k, e in felder.items()}
            for e in felder.values():
                e.set_text("")
            try:
                if r == "los" and self._gueltig(gen):
                    if self.schreibt:
                        self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
                    else:
                        los(pws)
            finally:
                pws.clear()
                felder.clear()
                GLib.idle_add(lambda: (d.set_extra_child(None), False)[1])      # Felder freigeben
        d.connect("response", antwort)
        d.present(self.f)
        return d

    def _pw_quellen(self, quellen) -> list[fremdquellen.Quelle]:
        out = {}
        for q in quellen:
            if q is not None and q.schluessel in self.mit_hp:
                out.setdefault(q.schluessel, q)
        return list(out.values())

    @staticmethod
    def _liste(namen: list[str], n: int = 8) -> str:
        zeilen = [f"• {x}" for x in namen[:n]]
        if len(namen) > n:
            rest = len(namen) - n
            zeilen.append(ntr("• … und {n} weiterer", "• … und {n} weitere", rest).format(n=rest))
        return "\n".join(zeilen)

    def _neu_einlesen(self, gen: int):
        if self._gueltig(gen):
            self.f._einlesen(synchronisieren=False)
            self._spaeter_zeigen()

    def _ausfall_melden(self, gen: int, n: int):
        """Verbindung während einer Änderung verloren: sperren und sagen, was schon gespeichert ist.
        Nach gewolltem Sperren (andere Generation) nichts melden."""
        if gen == self._gen:
            self.f.ausfall_pruefen(ntr("{n} Änderung war schon gespeichert.", "{n} Änderungen waren schon gespeichert.",
                                       n).format(n=n) if n > 0 else "")

    def _ausfuehren(self, ziel: schreiben.Ziel, arbeit, erledigt, wiederholen, rueck=None, gesamt: int = 0,
                    titel: str = ""):
        """arbeit(abbruch) im bw-Faden; erledigt(ergebnis) danach im Hauptfaden. Alles, was den
        Tresor verändert hat, steht im Journal des Ziels – auch nach einem Fehler gibt es dafür
        Rückgängig. Bei fehlendem/falschem Hauptpasswort ruft es wiederholen(fehlertext) auf."""
        gen = self._gen
        marke = ziel.zaehler
        abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
        self.schreibt = True
        self._spaeter_zeigen()
        self._fortschritt_start(abbruch, titel or tr("Schreibe in den Haupttresor …"), gesamt)

        def ende():
            if self._aktion_abbruch is abbruch:
                self._aktion_abbruch = None
                self.schreibt = False
                self.f.fortschritt.beenden()

        def fertig(erg):
            ende()
            if not self._gueltig(gen):        # geschrieben, aber beim Sync danach ausgefallen
                self._ausfall_melden(gen, ziel.zaehler - marke)
                return
            erledigt(erg)
            self._rueck_toast(ziel, ziel.seit(marke), rueck, gesamt=ziel.zaehler - marke)
            self._neu_einlesen(gen)

        def fehler(e):
            ende()
            if not self._gueltig(gen):
                self._ausfall_melden(gen, ziel.zaehler - marke)
                return
            teil = getattr(e, "teilweise", None)
            if teil:
                erledigt(teil)
            neu = ziel.seit(marke)
            if neu:
                n = ziel.zaehler - marke
                self._rueck_toast(ziel, neu, rueck,
                                  tr("{text}, dann abgebrochen").format(text=neu[0].text) if n == 1 and
                                  neu[0].art in ("ordner", "ordner_leer") and neu[0].text else
                                  ntr("{n} geändert, dann abgebrochen", "{n} geändert, dann abgebrochen", n).format(n=n),
                                  gesamt=n)
                self._neu_einlesen(gen)
            else:
                self.f.liste.invalidate_headers()      # „Zusammenführen …“ wieder anklickbar
            if isinstance(e, fremdquellen.HauptpasswortNoetig):
                if getattr(e, "quelle", None):
                    self.mit_hp.add(e.quelle)
                wiederholen(str(e))
            else:
                self.f._toast(str(e) if isinstance(e, (fremdquellen.QuelleFehler, schreiben.BwFehler))
                              else tr("Schreiben fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
            self._spaeter_zeigen()

        self.f._bw(lambda: arbeit(abbruch), fertig, fehler)

    def _fortschritt_start(self, abbruch, titel: str, gesamt: int):
        """Leiste unten im Fenster; ab zwei Teilen mit Zähler und „Abbrechen“.
        EN: bar at the bottom of the window; with a counter and Cancel from two parts up."""
        def weiter(nr):
            if self._aktion_abbruch is abbruch and not abbruch.abgebrochen:
                self.f.fortschritt.schritt(nr)
        abbruch.bei_schritt = lambda nr: GLib.idle_add(lambda: (weiter(nr), False)[1])
        self.f.fortschritt.starten(titel, gesamt, abbruch.abbrechen if gesamt > 1 else None)

    def _rueck_toast(self, ziel, aktionen: list, rueck, text: str = "", gesamt: int | None = None):
        if not aktionen:
            return
        n = len(aktionen)
        m = gesamt or n
        text = text or (aktionen[0].text if n == 1 else ntr("{n} Änderung", "{n} Änderungen", m).format(n=m))
        if gesamt is not None and gesamt > n:
            # das Journal hält nur die letzten Schritte (alte Passwörter nicht unbegrenzt im Speicher)
            text = ntr("{text} – rückgängig nur die letzte ({n})", "{text} – rückgängig nur die letzten {n}",
                       n).format(text=text, n=n)
            rueck = None                   # Anzeige danach per Neu-Einlesen, nicht per Teil-Rückgabe
        toast = toast_text(text, button_label=tr("Rückgängig"), timeout=10)
        toast.connect("button-clicked", lambda *_: self._rueckgaengig(ziel, list(aktionen), rueck))
        self.f.toasts.add_toast(toast)

    def _rueckgaengig(self, ziel, aktionen: list, rueck=None):
        if ziel is not self.ziel or self.schreibt:
            self.f._toast(tr("Rückgängig gerade nicht möglich") if self.schreibt
                          else tr("Nichts mehr rückgängig zu machen (gesperrt)"))
            return
        gen = self._gen
        abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
        self.schreibt = True
        self._spaeter_zeigen()
        self._fortschritt_start(abbruch, tr("Mache rückgängig …"), 0)

        def ende():
            if self._aktion_abbruch is abbruch:
                self._aktion_abbruch = None
                self.schreibt = False
                self.f.fortschritt.beenden()

        def fertig(text):
            ende()
            if not self._gueltig(gen):
                return
            if rueck:
                rueck()
            self.f._toast(text)
            self._neu_einlesen(gen)

        def fehler(e):
            ende()
            if not self._gueltig(gen):
                return
            grund = str(e) if isinstance(e, schreiben.BwFehler) else type(e).__name__
            offen = ziel.seit(0)
            rest = [a for a in aktionen if any(a is x for x in offen)]
            if rest and len(rest) < len(aktionen):
                self._rueck_toast(ziel, rest, rueck, tr("Teilweise rückgängig ({grund}) – Rest erneut versuchen?").format(grund=grund))
            elif rest:                 # erneut versuchen lassen: ein zweiter Anlauf macht beim Rest weiter
                self._rueck_toast(ziel, rest, rueck, tr("Rückgängig fehlgeschlagen: {grund}").format(grund=grund))
            else:
                self.f._toast(tr("Rückgängig fehlgeschlagen: {grund}").format(grund=grund))
            self._neu_einlesen(gen)

        self.f._bw(lambda: ziel.rueckgaengig(aktionen), fertig, fehler)

    # --- übernehmen (fehlt im Haupttresor)
    @staticmethod
    def _zugang(f: abgleich.Fund) -> tuple[str, str]:
        return domains.adresse(f.uri) or f.anzeige.casefold(), (f.benutzer or "").strip().casefold()

    @staticmethod
    def _neu_moeglich(f: abgleich.Fund) -> bool:
        """Fehlt ganz, oder im Tresor gibt es nur eine andere Adresse derselben Domain."""
        return f.kategorie == abgleich.FEHLT or f.andere_adresse

    def _geschwister(self, f: abgleich.Fund, mit_ignorierten: bool = False) -> list[abgleich.Fund]:
        """Andere Fundstellen derselben Seite + desselben Benutzers (anderes Passwort).
        Ignorierte werden nie angeboten, nach der Übernahme aber mit eingeordnet."""
        if self.ergebnis is None:
            return []
        return [x for x in self.ergebnis.funde if x is not f and self._neu_moeglich(x)
                and (mit_ignorierten or not self._ignoriert(x)) and self._zugang(x) == self._zugang(f)]

    def _sync_warnung(self) -> str:
        """Browser als Haupttresor: deren Synchronisierung sieht Änderungen an den Dateien evtl. nicht."""
        bw = self.f.bw
        q = getattr(bw, "quelle", None)
        h = bereinigen.sync_hinweis(q) if q is not None else None
        if not h:
            return ""
        return "\n\n⚠ " + tr("Die Browser-Synchronisierung ist an: direkt in die Datei geschriebene Änderungen "
                              "übernimmt sie eventuell nicht und kann sie mit dem Stand vom Server überschreiben.")

    def uebernehmen_fragen(self, funde: list[abgleich.Fund], fehlertext: str = ""):
        # je Seite + Benutzer nur einmal übernehmen – das jüngste Passwort
        beste: dict = {}
        alle = list(funde)
        for f in funde:
            alle += [x for x in self._geschwister(f) if x not in alle]
        for f in alle:
            if not self._neu_moeglich(f):
                continue
            alt = beste.get(self._zugang(f))
            if alt is None or (f.geaendert and (alt.geaendert is None or f.geaendert > alt.geaendert)):
                beste[self._zugang(f)] = f
        stellen = [(f, *self._fundstelle(f)) for f in beste.values()]
        stellen = [(f, q, ref) for f, q, ref in stellen if q is not None]
        ohne_web = 0
        if self.f.profil.art in ("firefox", "chromium"):      # Browser speichern nur Webadressen
            from tresorwart.lokaler_tresor import _origin
            vorher = len(stellen)
            stellen = [(f, q, ref) for f, q, ref in stellen if _origin([f.uri] if f.uri else [])]
            ohne_web = vorher - len(stellen)
            if not stellen and ohne_web:
                self.f._toast(tr("Der Browser speichert nur Webadressen (http/https) – nichts zu übernehmen"))
                return
        if not stellen:
            self.f._toast(tr("Quelle nicht mehr verfügbar – bitte neu einlesen"))
            return
        n = len(stellen)
        text = (ntr("{n} Zugang wird als neuer Eintrag in „{konto}“ angelegt:",
                    "{n} Zugänge werden als neue Einträge in „{konto}“ angelegt:", n).format(n=n, konto=self.f.profil.titel)
                if n > 1 else tr("Neuer Eintrag in „{konto}“:").format(konto=self.f.profil.titel)) + "\n"
        text += self._liste([tr("{name} · {benutzer} · aus {quelle}").format(
                                 name=f.name or f.anzeige, benutzer=f.benutzer or tr("(ohne Benutzer)"), quelle=q.name)
                             for f, q, _ in stellen])
        doppelt = sum(len(self._geschwister(f)) for f, _, _ in stellen)
        if doppelt:
            text += "\n\n" + ntr(
                "{n} weitere Fundstelle mit gleicher Seite und gleichem Benutzer, aber anderem Passwort: "
                "übernommen wird jeweils das jüngste.",
                "{n} weitere Fundstelle(n) mit gleicher Seite und gleichem Benutzer, aber anderem Passwort: "
                "übernommen wird jeweils das jüngste.", doppelt).format(n=doppelt)
        text += "\n\n" + tr("Das Passwort wird dazu einmal frisch aus der Quelle gelesen. "
                             "Die Quelle selbst bleibt unverändert.")
        if len(stellen) > schreiben.JOURNAL_LAENGE:
            j = schreiben.JOURNAL_LAENGE
            text += " " + ntr("Rückgängig machen lassen sich danach nur die letzte Übernahme.",
                              "Rückgängig machen lassen sich danach nur die letzten {n} Übernahmen.", j).format(n=j)
        if self.f.profil.art in ARTEN_LOKAL:
            text += " " + (tr("Übernommen werden nur Adresse, Benutzer und Passwort – Notizen, TOTP und Zusatzfelder "
                              "nicht. Der Browser muss dafür geschlossen sein.") if self.f.profil.art != "schluesselbund"
                           else tr("Übernommen werden nur Adresse, Benutzer und Passwort "
                                   "(als Web-Formular-Passwort)."))
            if ohne_web:
                text += " " + ntr("{n} Zugang ohne Webadresse wird übersprungen.",
                                  "{n} Zugänge ohne Webadresse werden übersprungen.", ohne_web).format(n=ohne_web)
            text += self._sync_warnung()
        ziel = self._ziel()

        def los(pws):
            pws = dict(pws)
            if not self._alter_merken([((domains.host_aus_uri(f.uri) or "", f.benutzer), f.pw_sha1, f.geaendert,
                                        f.datum_belegt) for f, _, _ in stellen]):
                return

            def arbeit(abbruch):
                fertig, stapel = [], fremdquellen.Stapel()
                try:
                    for f, q, ref in stellen:
                        abbruch.schritt()
                        k = q.klartext(ref, pws.get(q.schluessel), abbruch, pw_sha1=f.pw_sha1, stapel=stapel)
                        try:
                            abbruch.pruefen()
                            u = schreiben.Uebernahme(k.name or f.name or f.anzeige, k.benutzer, k.passwort,
                                                     k.uris or ([f.uri] if f.uri else []), k.totp, k.notizen)
                        finally:
                            k.leeren()
                        try:
                            fertig.append((f, ziel.uebernehmen(u)))
                        except schreiben.BwFehler as e:
                            if not isinstance(e, schreiben.SchonVorhanden) or len(stellen) == 1:
                                raise
                            # im Browser schon vorhanden: überspringen, den Rest weiter übernehmen
                except Exception as e:
                    e.teilweise = fertig
                    raise
                finally:
                    stapel.__exit__()
                    pws.clear()
                return fertig

            alt = {}

            def erledigt(paare):
                for f, a in paare:
                    andere = self._geschwister(f, mit_ignorierten=True)
                    for x in [f, *andere]:
                        alt.setdefault(id(x), (x, x.kategorie, list(x.tresor_ids)))
                    for x in andere:
                        # gegen den neuen Eintrag: jüngere Fundstelle = neuer, sonst abweichend
                        x.kategorie = abgleich.NEUER if (x.geaendert and f.geaendert and x.geaendert > f.geaendert) \
                            else abgleich.ABWEICHEND
                        x.tresor_ids = [a.neu_id] if a.neu_id else []
                    f.kategorie, f.tresor_ids = abgleich.GLEICH, [a.neu_id] if a.neu_id else []
                    self.auswahl.pop(id(f), None)

            def rueck():
                for x, kat, ids in alt.values():
                    x.kategorie, x.tresor_ids = kat, ids

            self._ausfuehren(ziel, arbeit, erledigt,
                             lambda t: self.uebernehmen_fragen([f for f in funde if self._neu_moeglich(f)], t),
                             rueck, gesamt=len(stellen))
        # Übersetzer: Knopf im Bestätigungsdialog, übernimmt die Zugänge in den Haupttresor
        self._bestaetigen(tr("In den Haupttresor übernehmen?"), text, self._pw_quellen(q for _, q, _ in stellen), los,
                          tr("Übernehmen"), fehlertext)

    # --- Passwort ersetzen (anderswo neuer/abweichend)
    def _alter_merken(self, daten: list[tuple]) -> bool:
        """False = nicht speicherbar, dann auch nichts übernehmen (sonst fehlte später das wirkliche Alter)."""
        try:
            self.allgemein.pw_daten_merken(daten)
            return True
        except OSError:
            self.f._toast(tr("Einstellungen lassen sich nicht speichern – nichts geändert"))
            return False

    def _ersetzen_merken(self, paare: list[tuple]) -> bool:
        """Wirkliches Alter des neuen und (für Rückgängig) des bisherigen Passworts merken."""
        return self._alter_merken(
            [(e.id, e.pw_sha1, e.pw_geaendert, e.pw_datum_belegt) for _, e in paare]
            + [(e.id, f.pw_sha1, f.geaendert, f.datum_belegt) for f, e in paare])

    def _juengere(self, fund: abgleich.Fund) -> list[abgleich.Fund]:
        return abgleich.juengere(fund, self.ergebnis.funde if self.ergebnis else [], self._ignoriert)

    def _juengere_anderswo(self, fund: abgleich.Fund) -> bool:
        """Nie ein älteres Passwort übernehmen, solange ein anderer Speicher ein jüngeres hat: der Eintrag
        bekäme das heutige Datum und das wirklich aktuelle gälte danach als veraltet.
        EN: never import an older password while another store holds a younger one."""
        j = self._juengere(fund)
        if j:
            self.f._toast(tr("{quelle} hat für diesen Zugang ein noch jüngeres Passwort – bitte das übernehmen oder "
                             "dort ausblenden").format(quelle=j[0].quellen[0] if j[0].quellen else "?"))
        return bool(j)

    def ersetzen_fragen(self, fund: abgleich.Fund, fehlertext: str = ""):
        q, ref = self._fundstelle(fund)
        ziel_e = next((e for e in self.f.eintraege if e.id in self._ziele(fund)[:1]), None)
        if q is None or ziel_e is None:
            self.f._toast(tr("Quelle oder Eintrag nicht mehr da – bitte neu einlesen"))
            return
        if ziel_e.geteilt:
            self.f._toast(tr("Geteilter Eintrag einer Organisation – bitte in Bitwarden selbst ändern"))
            return
        if fund.kategorie == abgleich.ABWEICHEND and self.f.profil.art in ARTEN_LOKAL:
            # ohne Passwortverlauf wäre das neuere Passwort im Haupttresor nach dem Sperren weg
            self.f._toast(tr("Die Fundstelle ist älter als der Haupttresor – ohne Passwortverlauf wird nicht ersetzt"))
            return
        if self._juengere_anderswo(fund):
            return
        werte = dict(eintrag=ziel_e.name, benutzer=ziel_e.benutzer or tr("ohne Benutzer"), quelle=q.name,
                     datum=fund.geaendert)
        text = (tr("Das Passwort von „{eintrag}“ ({benutzer}) im Haupttresor wird durch das aus {quelle} "
                   "(dort geändert {datum:%d.%m.%Y}) ersetzt.").format(**werte) if fund.geaendert
                else tr("Das Passwort von „{eintrag}“ ({benutzer}) im Haupttresor wird durch das aus {quelle} "
                        "ersetzt.").format(**werte))
        if self.f.profil.art in ARTEN_LOKAL:
            text += " " + tr("Achtung: {konto} führt keinen Passwortverlauf – das bisherige Passwort gibt es danach "
                             "nur bis zum Sperren (Rückgängig).").format(konto=self.f.profil.titel)
        else:
            text += " " + tr("Das bisherige bleibt im Passwortverlauf (auch nach Rückgängig steht das übernommene "
                             "dort); Adressen aus der Quelle, die im Eintrag fehlen, werden ergänzt.")
        if self.f.profil.art in ARTEN_LOKAL:
            text += self._sync_warnung()
        if fund.kategorie == abgleich.ABWEICHEND:
            text += "\n\n" + tr("Achtung: Die Fundstelle ist älter als der Tresor – sie ist vermutlich veraltet.")
        elif not fund.datum_belegt:
            text += "\n\n" + tr("Achtung: Das Datum kann auch nur der Tag eines Imports sein. Bitte erst prüfen, "
                                "welches Passwort noch gilt.")
        if fund.andere_adresse:
            text += "\n\n" + tr("Achtung: Die Adressen sind verschieden, es kann ein anderes Konto oder Gerät sein. "
                                "Quelle: {quelle}, Haupttresor: {tresor}").format(
                                    quelle=domains.adresse(fund.uri) or fund.anzeige,
                                    tresor=", ".join(sorted(ziel_e.adressen)[:4]))
        ziel = self._ziel()

        def los(pws):
            pws = dict(pws)
            if not self._ersetzen_merken([(fund, ziel_e)]):
                return

            def arbeit(abbruch):
                try:
                    k = q.klartext(ref, pws.get(q.schluessel), abbruch, pw_sha1=fund.pw_sha1)
                finally:
                    pws.clear()
                try:
                    abbruch.pruefen()
                    a = ziel.passwort_ersetzen(ziel_e.id, k.passwort, k.uris, erwartet_sha1=ziel_e.pw_sha1)
                finally:
                    k.leeren()
                return [a]
            vorher = (fund.kategorie, list(fund.tresor_ids))

            def erledigt(_a):
                fund.kategorie = abgleich.GLEICH

            def rueck():
                fund.kategorie, fund.tresor_ids = vorher
            self._ausfuehren(ziel, arbeit, erledigt, lambda t: self.ersetzen_fragen(fund, t), rueck)
        # Übersetzer: Knopf im Bestätigungsdialog, ersetzt das Passwort
        self._bestaetigen(tr("Passwort im Haupttresor ersetzen?"), text, self._pw_quellen([q]), los, tr("Ersetzen"),
                          fehlertext)

    def ersetzen_mehrere_fragen(self, funde: list[abgleich.Fund], fehlertext: str = ""):
        """Nur „anderswo neuer“: dort jünger als im Haupttresor, daher ohne Einzelrückfrage sammelbar.
        EN: only "newer elsewhere": younger than in the main vault, so safe to do in one go."""
        stellen = []
        for f in funde:
            # bloßes Importdatum: das Passwort kann älter sein als das im Haupttresor → nur einzeln
            if f.kategorie != abgleich.NEUER or not f.datum_belegt or f.nur_einzeln or len(self._ziele(f)) != 1:
                continue
            q, ref = self._fundstelle(f)
            ziel_e = next((e for e in self.f.eintraege if e.id == self._ziele(f)[0]), None)
            if q is None or ziel_e is None or ziel_e.geteilt:
                continue
            stellen.append((f, q, ref, ziel_e))
        # liegt ein jüngeres anderswo, ist hier aber nicht dabei: nicht überschreiben
        dabei = [st[0] for st in stellen]
        uebersprungen = [f for f in dabei if any(x not in dabei for x in self._juengere(f))]
        stellen = [st for st in stellen if st[0] not in uebersprungen]
        # je Tresor-Eintrag nur einmal ersetzen – mit der jüngsten Fundstelle
        # EN: replace each vault entry only once – with the youngest find
        je_eintrag: dict[str, tuple] = {}
        for st in stellen:
            alt = je_eintrag.get(st[3].id)
            if alt is None or (st[0].geaendert and (alt[0].geaendert is None or st[0].geaendert > alt[0].geaendert)):
                je_eintrag[st[3].id] = st
        stellen = list(je_eintrag.values())
        if not stellen and uebersprungen and self._juengere_anderswo(uebersprungen[0]):
            return
        if not stellen:
            self.f._toast(tr("Quelle oder Eintrag nicht mehr da – bitte neu einlesen"))
            return
        begrenzt = 0
        if self.f.profil.art in ARTEN_LOKAL and len(stellen) > schreiben.JOURNAL_LAENGE:
            # ohne Passwortverlauf hält nur das Journal die alten Passwörter – nie mehr ersetzen, als es fasst
            # EN: without password history only the journal keeps old passwords – never replace more than it holds
            begrenzt = len(stellen) - schreiben.JOURNAL_LAENGE
            stellen = stellen[:schreiben.JOURNAL_LAENGE]
        n = len(stellen)
        text = ntr("Bei {n} Eintrag in „{konto}“ wird das Passwort durch das neuere aus dem Nebenspeicher ersetzt:",
                   "Bei {n} Einträgen in „{konto}“ wird das Passwort durch das neuere aus dem Nebenspeicher ersetzt:",
                   n).format(n=n, konto=self.f.profil.titel) + "\n"
        text += self._liste([tr("{name} · {benutzer} · aus {quelle}").format(
            name=e.name, benutzer=e.benutzer or tr("(ohne Benutzer)"), quelle=q.name) for _, q, _, e in stellen])
        if self.f.profil.art in ARTEN_LOKAL:
            text += "\n\n" + tr("Achtung: {konto} führt keinen Passwortverlauf – die bisherigen Passwörter gibt es "
                                 "danach nur bis zum Sperren (Rückgängig).").format(konto=self.f.profil.titel)
            if begrenzt:
                text += " " + ntr("Darum höchstens {max} auf einmal – {n} weiterer bleibt für den nächsten Durchgang.",
                                  "Darum höchstens {max} auf einmal – {n} weitere bleiben für den nächsten Durchgang.",
                                  begrenzt).format(max=schreiben.JOURNAL_LAENGE, n=begrenzt)
            text += self._sync_warnung()
        else:
            text += "\n\n" + tr("Die bisherigen bleiben im Passwortverlauf; Adressen aus der Quelle, die im Eintrag "
                                 "fehlen, werden ergänzt.")
        if n > schreiben.JOURNAL_LAENGE:
            j = schreiben.JOURNAL_LAENGE
            text += " " + ntr("Rückgängig machen lässt sich danach nur die letzte Änderung.",
                              "Rückgängig machen lassen sich danach nur die letzten {n} Änderungen.", j).format(n=j)
        ziel = self._ziel()

        def los(pws):
            pws = dict(pws)
            if not self._ersetzen_merken([(f, e) for f, _, _, e in stellen]):
                return
            von_hand: list[str] = []

            def arbeit(abbruch):
                fertig, stapel = [], fremdquellen.Stapel()
                try:
                    for f, q, ref, ziel_e in stellen:
                        abbruch.schritt()
                        k = q.klartext(ref, pws.get(q.schluessel), abbruch, pw_sha1=f.pw_sha1, stapel=stapel)
                        try:
                            abbruch.pruefen()
                            fertig.append((f, ziel.passwort_ersetzen(ziel_e.id, k.passwort, k.uris,
                                                                    erwartet_sha1=ziel_e.pw_sha1)))
                        except schreiben.VonHandNoetig:
                            if len(stellen) == 1:
                                raise
                            von_hand.append(ziel_e.name)       # diesen auslassen, den Rest weiter ersetzen
                        finally:
                            k.leeren()
                except Exception as e:
                    e.teilweise = fertig
                    raise
                finally:
                    stapel.__exit__()
                    pws.clear()
                return fertig
            vorher = {id(f): (f, f.kategorie, list(f.tresor_ids)) for f, _, _, _ in stellen}

            def erledigt(paare):
                if von_hand:
                    self.f._toast(ntr("{n} Eintrag ausgelassen, bitte von Hand ändern: {namen}",
                                      "{n} Einträge ausgelassen, bitte von Hand ändern: {namen}", len(von_hand)).format(
                                          n=len(von_hand), namen=", ".join(von_hand[:3])))
                for f, _a in paare:
                    f.kategorie = abgleich.GLEICH
                    self.auswahl.pop(id(f), None)

            def rueck():
                for f, kat, ids in vorher.values():
                    f.kategorie, f.tresor_ids = kat, ids
            self._ausfuehren(ziel, arbeit, erledigt,
                             lambda t: self.ersetzen_mehrere_fragen([f for f, *_ in stellen], t), rueck,
                             gesamt=len(stellen))
        # Übersetzer: Knopf im Bestätigungsdialog, ersetzt mehrere Passwörter
        self._bestaetigen(tr("Passwörter im Haupttresor ersetzen?"), text, self._pw_quellen(q for _, q, _, _ in stellen),
                          los, tr("Ersetzen"), fehlertext)

    # --- Dubletten gesammelt zusammenführen (nur eindeutige Gruppen)
    def gruppe_zusammenfuehren_fragen(self, gruppe: list):
        """Eine Konto-Gruppe aus der Prüfansicht (jüngster Eintrag zuerst) einzeln zusammenführen."""
        e0 = gruppe[0]
        self.zusammenfuehren_fragen(abgleich.Dublette((e0.domains or e0.hosts or [""])[0], e0.benutzer,
                                                      [e.id for e in gruppe], len({e.pw_sha1 for e in gruppe}) == 1),
                                    geordnet=True)

    def dubletten_sammeln_fragen(self, gruppen: list, fehlertext: str = ""):
        if self.schreibt:
            self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
            return
        da = {e.id for e in self.f.eintraege}
        gruppen = [g for g in gruppen if abgleich.eindeutig(g) and all(e.id in da for e in g)]
        if not gruppen:
            self.f._toast(tr("Keine eindeutigen doppelten Einträge – bitte neu einlesen"))
            return
        n_g, n_weg = len(gruppen), sum(len(g) - 1 for g in gruppen)
        text = ntr("{n} Konto mit doppelten Einträgen wird zusammengeführt, {weg} Eintrag kommt in den Papierkorb:",
                   "{n} Konten mit doppelten Einträgen werden zusammengeführt, {weg} Einträge kommen in den Papierkorb:",
                   n_g).format(n=n_g, weg=n_weg) + "\n"
        text += self._liste([tr("{seite} · {benutzer}: „{name}“ bleibt, {weg} weg").format(
            seite=(g[0].domains or g[0].hosts or ["?"])[0], benutzer=g[0].benutzer, name=g[0].name, weg=len(g) - 1)
            for g in gruppen], 12)
        text += "\n\n" + tr("Nur eindeutige Fälle: dieselben Adressen, gleicher Benutzer, gleiches Passwort. Behalten "
                             "wird jeweils der jüngste Eintrag; Adressen, Ordner und Favorit der anderen kommen hinein. "
                             "Unterscheidet sich irgendein Feld (Name, Notizen, Einmalcode, eigene Felder, Ordner), "
                             "wird das Konto übersprungen und bleibt zum Prüfen. Die anderen Einträge landen im "
                             "Papierkorb und lassen sich dort wiederherstellen.")
        if n_g > schreiben.JOURNAL_LAENGE:
            text += " " + tr("Der Knopf „Rückgängig“ gilt nur für die letzten {n}; alles andere holt man aus dem "
                             "Papierkorb zurück.").format(n=schreiben.JOURNAL_LAENGE)
        text += " " + tr("Das kann bei vielen Einträgen einige Minuten dauern. Abbrechen geht jederzeit unten im "
                             "Fenster, auch Sperren bricht ab.")
        ziel = self._ziel()

        def los(_pws):
            uebersprungen = []

            def arbeit(abbruch):
                fertig = []
                try:
                    ziel.zusammenfuehren_viele([[e.id for e in g] for g in gruppen], abbruch.schritt, fertig,
                                               uebersprungen)
                except Exception as e:
                    e.teilweise = fertig
                    raise
                return fertig

            def erledigt(_a):
                if uebersprungen:
                    n = len(uebersprungen)
                    self.f._toast(ntr("{n} Konto übersprungen (abweichende Felder, Passkey oder Anhang) – "
                                      "bitte einzeln zusammenführen",
                                      "{n} Konten übersprungen (abweichende Felder, Passkey oder Anhang) – "
                                      "bitte einzeln zusammenführen", n).format(n=n))
            self._ausfuehren(ziel, arbeit, erledigt, lambda t: self.dubletten_sammeln_fragen(gruppen, t),
                             gesamt=n_g, titel=tr("Führe Dubletten zusammen …"))
        # Übersetzer: Knopf im Bestätigungsdialog, führt viele Dubletten zusammen
        self._bestaetigen(tr("Doppelte Einträge zusammenführen?"), text, [], los, tr("Zusammenführen"), fehlertext)

    # --- Dubletten zusammenführen
    def zusammenfuehren_fragen(self, d: abgleich.Dublette, geordnet: bool = False):
        """Erst die beteiligten Einträge vollständig vergleichen, dann bei Abweichungen fragen.
        geordnet: d.tresor_ids steht schon in der Reihenfolge der Liste (erster = bleibt).
        EN: compare the entries fully first, then ask about differences."""
        if self.schreibt:
            self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
            return
        es = [e for e in self.f.eintraege if e.id in d.tresor_ids]
        if len(es) < 2:
            self.f._toast(tr("Dublette nicht mehr da – bitte neu einlesen"))
            return
        if geordnet:
            es.sort(key=lambda e: d.tresor_ids.index(e.id))
        else:
            es.sort(key=lambda e: (e.pw_geaendert is not None, e.pw_geaendert.timestamp() if e.pw_geaendert else 0,
                                   e.id), reverse=True)
        behalten, weg = es[0], es[1:]
        ziel = self._ziel()
        gen = self._gen

        def da(konflikte):
            if self._gueltig(gen):
                self._zusammenfuehren_dialog(d, behalten, weg, ziel, konflikte)

        def fehler(e):
            if self._gueltig(gen):
                self.f._toast(str(e) if isinstance(e, schreiben.BwFehler)
                              else tr("Vergleich fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
        self.f._bw(lambda: ziel.zusammenfuehren_pruefen(behalten.id, [e.id for e in weg]), da, fehler)

    def _zusammenfuehren_dialog(self, d, behalten, weg, ziel, v: schreiben.Vergleich):
        """Vergleichstabelle: je Feld eine Zeile, je Eintrag eine Spalte; wo sich Werte unterscheiden,
        wird in der Zeile gewählt (vorgewählt: der Eintrag, der bleibt).
        EN: comparison table: one row per field, one column per entry; choose where values differ."""
        n = len(v.spalten)
        grid = Gtk.Grid(column_spacing=18, row_spacing=10, margin_top=12, margin_bottom=12,
                        margin_start=18, margin_end=18)

        def lab(text, klassen=(), breite=28):
            return Gtk.Label(label=text, xalign=0, yalign=0, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR,
                             max_width_chars=breite, width_chars=min(breite, 22), css_classes=list(klassen))

        # Kopf: Spaltennamen, „bleibt“ / „in den Papierkorb“
        for j, (_i, name, unter) in enumerate(v.spalten):
            kopf = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            kopf.append(lab(name, ["heading"]))
            kopf.append(lab(tr("bleibt") if j == 0 else tr("kommt in den Papierkorb"),
                            ["caption", "success" if j == 0 else "dim-label"]))
            if unter:
                kopf.append(lab(unter, ["caption", "dim-label"]))
            grid.attach(kopf, j + 1, 0, 1, 1)
        erg_kopf = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        erg_kopf.append(lab(tr("Ergebnis"), ["heading"]))
        erg_kopf.append(lab(tr("bearbeitbar"), ["caption", "accent"]))
        grid.attach(erg_kopf, n + 1, 0, 1, 1)
        grid.attach(Gtk.Separator(), 0, 2, n + 2, 1)
        # Warum steht die Ampel so? „Doppelter Eintrag“ nicht, das erledigt das Zusammenführen
        # EN: why this traffic light? Not "duplicate entry", merging takes care of that
        grid.attach(lab(tr("Bewertung"), ["dim-label"], 16), 0, 1, 1, 1)
        nach_id = {e.id: e for e in [behalten, *weg]}
        for j, (sid, _n, _u) in enumerate(v.spalten):
            e = nach_id[sid]
            zelle = Gtk.Box(spacing=8)
            ampel = _punkt(e.ampel)
            ampel.set_valign(Gtk.Align.START)
            ampel.set_margin_top(3)
            zelle.append(ampel)
            gruende = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            for b in pruefung.gruende(e):
                gruende.append(lab(b.text, ["caption", "error" if b.stufe == ROT else "warning"]))
            if gruende.get_first_child() is None:
                gruende.append(lab(tr("nur doppelt"), ["caption", "dim-label"]))
            zelle.append(gruende)
            grid.attach(zelle, j + 1, 1, 1, 1)
        spalte_von = {sid: j for j, (sid, _n, _u) in enumerate(v.spalten)}
        editoren: dict[str, object] = {}          # name/benutzer: Gtk.Entry, notizen: Gtk.TextBuffer
        adress_haken: list[tuple[Gtk.CheckButton, str]] = []
        regeln = self.ordner_stand()[0]
        ordner_opt, ordner_vor, ist_vorschlag = ordner.ergebnis_wahl(
            v.ordner, [behalten, *weg], regeln, ordner.ziele(self.f.eintraege, regeln))
        ordner_dd = Gtk.DropDown(model=Gtk.StringList.new([o[0] or tr("ohne Ordner") for o in ordner_opt]),
                                 selected=ordner_vor, valign=Gtk.Align.START)

        def erster_wert(key):
            return next((t for t in v.texte.get(key, []) if t), "")

        def vorgabe(key, auswahl):
            if auswahl == "alle":
                return v.notizen_alle
            if auswahl in spalte_von:
                return v.texte[key][spalte_von[auswahl]]
            return v.notizen_alle if key == "notizen" else (v.texte[key][0] or erster_wert(key))
        knoepfe: dict[str, list[tuple[Gtk.CheckButton, str]]] = {}
        zeile_nr = 3
        for z in v.zeilen:
            links = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            links.append(lab(z.titel, ["heading"] if z.wahl else ["dim-label"], 16))
            grid.attach(links, 0, zeile_nr, 1, 1)
            liste = []
            erste = None
            for j, w in enumerate(z.werte):
                if z.wahl and w not in ("–", ""):
                    cb = Gtk.CheckButton(child=lab(w))
                    if erste is None:
                        erste = cb
                    else:
                        cb.set_group(erste)
                    liste.append((cb, v.spalten[j][0]))
                    grid.attach(cb, j + 1, zeile_nr, 1, 1)
                else:
                    # grau = nichts Neues (gleich oder leer); „+ …“ = kommt dazu
                    # EN: dimmed = nothing new; "+ …" = gets added
                    grau = j > 0 and not z.wahl and (w in ("–", "", tr("(gleich)")) or w == z.werte[0])
                    grid.attach(lab(w, ["dim-label"] if grau else []), j + 1, zeile_nr, 1, 1)
            if z.wahl:
                if z.mit_alle:
                    alle_cb = Gtk.CheckButton(child=lab(tr("alle zusammen"), ["caption"], 16))
                    alle_cb.set_group(erste)
                    links.append(alle_cb)
                    liste.append((alle_cb, "alle"))
                    alle_cb.set_active(True)
                else:
                    start_id = behalten.id
                    if z.schluessel == "ordner" and ordner_opt[ordner_vor][1] == "eintrag":
                        start_id = ordner_opt[ordner_vor][2]       # echter Ordner geht vor Import-Ordner
                    (next((cb for cb, i in liste if i == start_id), None) or liste[0][0]).set_active(True)
                knoepfe[z.schluessel] = liste
            # Ergebnis-Spalte – EN: result column
            if z.schluessel in ("name", "benutzer", "notizen"):
                key = z.schluessel
                aktiv = next((i for cb, i in knoepfe.get(key, []) if cb.get_active()), None)
                start = vorgabe(key, aktiv)
                if key == "notizen":
                    puffer = Gtk.TextBuffer(text=start)
                    tv_n = Gtk.TextView(buffer=puffer, wrap_mode=Gtk.WrapMode.WORD_CHAR, top_margin=6,
                                        bottom_margin=6, left_margin=6, right_margin=6)
                    rahmen = Gtk.ScrolledWindow(child=tv_n, min_content_height=90, max_content_height=200,
                                                propagate_natural_height=True, css_classes=["card"],
                                                hscrollbar_policy=Gtk.PolicyType.NEVER, width_request=240)
                    grid.attach(rahmen, n + 1, zeile_nr, 1, 1)
                    editoren[key] = puffer
                else:
                    feld = Gtk.Entry(text=start, width_chars=22, valign=Gtk.Align.START)
                    grid.attach(feld, n + 1, zeile_nr, 1, 1)
                    editoren[key] = feld
                for cb, i in knoepfe.get(key, []):
                    def umgeschaltet(knopf, key=key, i=i):
                        if knopf.get_active():
                            editoren[key].set_text(vorgabe(key, i))    # Entry und TextBuffer
                    cb.connect("toggled", umgeschaltet)
            elif z.schluessel == "adressen" and v.adressen_alle:
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                for u in v.adressen_alle:
                    kurz = u if len(u) <= 48 else u[:46] + "…"
                    h = Gtk.CheckButton(child=lab(kurz), active=True, tooltip_text=u)
                    box.append(h)
                    adress_haken.append((h, u))
                grid.attach(box, n + 1, zeile_nr, 1, 1)
            elif z.schluessel == "ordner":
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                box.append(ordner_dd)
                if ist_vorschlag:
                    hinweis_o = lab(tr("Vorschlag nach den Ordner-Regeln"), ["caption", "dim-label"])
                    box.append(hinweis_o)
                    ordner_dd.connect("notify::selected", lambda dd, _p: hinweis_o.set_visible(
                        dd.get_selected() == ordner_vor))
                grid.attach(box, n + 1, zeile_nr, 1, 1)
                roh_von = {i: roh for i, roh, _n in v.ordner}
                for cb, i in knoepfe.get("ordner", []):
                    def ordner_um(knopf, i=i):
                        if knopf.get_active():
                            ordner_dd.set_selected(next(k for k, o in enumerate(ordner_opt)
                                                        if o[1] == "eintrag" and roh_von[o[2]] == roh_von[i]))
                    cb.connect("toggled", ordner_um)

                def knoepfe_um(*_a, roh_von=roh_von):
                    """Links nur markieren, was rechts gilt. EN: mark on the left only what applies on the right."""
                    k = ordner_dd.get_selected()
                    o = ordner_opt[k] if k < len(ordner_opt) else ("", "pfad", "")
                    passt = [cb for cb, i in knoepfe.get("ordner", []) if o[1] == "eintrag" and roh_von[o[2]] == roh_von[i]]
                    for cb, _i in knoepfe.get("ordner", []):
                        if cb not in passt:
                            cb.set_active(False)
                    if passt and not any(cb.get_active() for cb in passt):
                        passt[0].set_active(True)       # mehrere Spalten im selben Ordner: die erste
                ordner_dd.connect("notify::selected", knoepfe_um)
                knoepfe_um()
            zeile_nr += 1
        hinweis = tr("Fett = Werte unterscheiden sich: bitte wählen, was gelten soll. Name, Benutzer, Notizen "
                     "und Ordner lassen sich rechts unter „Ergebnis“ noch ändern, Adressen ohne Haken fallen weg. Alles andere "
                     "wird vereint: Felder kommen dazu, Leeres wird aufgefüllt. Nicht gewählte Passwörter, "
                     "Einmalcodes und verborgene Felder bleiben als verborgenes Feld „… (Dublette)“ erhalten. "
                     "Gleicher Buchstabe = gleiches Passwort.")
        grid.attach(Gtk.Separator(), 0, zeile_nr, n + 2, 1)
        grid.attach(lab(hinweis, ["caption", "dim-label"], 30 + 24 * (n + 1)), 0, zeile_nr + 1, n + 2, 1)

        sw = Gtk.ScrolledWindow(child=grid, propagate_natural_height=True, propagate_natural_width=True,
                                max_content_height=560, max_content_width=1200, vexpand=True)
        abbr = Gtk.Button(label=tr("Abbrechen"))
        los_k = Gtk.Button(label=tr("Zusammenführen"), css_classes=["suggested-action"])
        leiste = Gtk.Box(spacing=12, halign=Gtk.Align.END, margin_top=6, margin_bottom=12, margin_end=18)
        leiste.append(abbr)
        leiste.append(los_k)
        kopfzeile = Adw.HeaderBar(show_end_title_buttons=True)
        tv = Adw.ToolbarView(content=sw)
        tv.add_top_bar(kopfzeile)
        tv.add_bottom_bar(leiste)
        dlg = Adw.Dialog(title=tr("Dubletten zusammenführen"), child=tv,
                         content_width=min(1200, 460 + 260 * n), content_height=640)
        _beim_schliessen_freigeben(dlg)
        gen = self._gen

        def los(*_a):
            wahl = {k: next((i for cb, i in liste if cb.get_active()), None) for k, liste in knoepfe.items()}
            wahl = {k: x for k, x in wahl.items() if x}
            for key, ed in editoren.items():
                if isinstance(ed, Gtk.Entry):
                    wahl[f"{key}_text"] = ed.get_text()
                else:
                    wahl[f"{key}_text"] = ed.get_text(ed.get_start_iter(), ed.get_end_iter(), False)
                    ed.set_text("")
            if ordner_dd.get_selected() < len(ordner_opt):     # rechts gewählt gilt – EN: the result column wins
                _n, art, wert = ordner_opt[ordner_dd.get_selected()]
                wahl.pop("ordner", None)
                wahl["ordner" if art == "eintrag" else "ordner_text"] = wert
            if adress_haken:
                wahl["adressen_weg"] = tuple(u for h, u in adress_haken if not h.get_active())
            dlg.close()
            if not self._gueltig(gen):
                return
            if self.schreibt:
                self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
                return

            # das gewählte Passwort behält sein Alter (bei gleichem Passwort das jüngste belegte)
            es = sorted([behalten, *weg], key=lambda e: (e.pw_datum_belegt and e.pw_geaendert is not None,
                                                         e.pw_geaendert.timestamp() if e.pw_geaendert else 0))
            if not self._alter_merken([(behalten.id, e.pw_sha1, e.pw_geaendert, e.pw_datum_belegt) for e in es]):
                return

            def arbeit(abbruch):
                abbruch.pruefen()
                return [ziel.zusammenfuehren(behalten.id, [e.id for e in weg], wahl)]

            def erledigt(_a):
                if self.ergebnis is not None and d in self.ergebnis.dubletten:
                    self.ergebnis.dubletten.remove(d)

            def rueck():
                if self.ergebnis is not None and d not in self.ergebnis.dubletten:
                    self.ergebnis.dubletten.append(d)
            self._ausfuehren(ziel, arbeit, erledigt, lambda _t: None, rueck)
        los_k.connect("clicked", los)
        abbr.connect("clicked", lambda *_: dlg.close())
        dlg.set_default_widget(los_k)
        dlg.present(self.f)

    # ------------------------------------------------------------------ Ordner
    def _dialog(self, titel: str, inhalt: Gtk.Widget, knopf: Gtk.Button | None, breite=760, hoehe=680):
        abbr = Gtk.Button(label=tr("Abbrechen"))
        leiste = Gtk.Box(spacing=12, halign=Gtk.Align.END, margin_top=6, margin_bottom=12, margin_end=18)
        leiste.append(abbr)
        if knopf is not None:
            leiste.append(knopf)
        tv = Adw.ToolbarView(content=inhalt)
        tv.add_top_bar(Adw.HeaderBar())
        tv.add_bottom_bar(leiste)
        dlg = Adw.Dialog(title=titel, child=tv, content_width=breite, content_height=hoehe)
        _beim_schliessen_freigeben(dlg)
        abbr.connect("clicked", lambda *_: dlg.close())
        return dlg

    def ordner_stand(self):
        """(Regeln, Vorschläge), zwischengespeichert bis sich Einträge oder Regeln ändern.
        EN: (rules, suggestions), cached until entries or rules change."""
        import json
        schluessel = json.dumps(self.allgemein.ordner_regeln, sort_keys=True)
        c = getattr(self, "_ordner_cache", None)
        # Liste per „is“ vergleichen (id() kann nach Sperren wiederverwendet werden) – EN: compare by identity
        if c is None or c[0] is not self.f.eintraege or c[1] != schluessel:
            regeln = ordner.regeln_aus(self.allgemein.ordner_regeln)
            self._ordner_cache = (self.f.eintraege, schluessel, regeln, ordner.vorschlaege(self.f.eintraege, regeln))
        return self._ordner_cache[2], self._ordner_cache[3]

    def ordner_vorschlaege_zeigen(self):
        """Vorschläge je Ordner gruppiert; abhaken, Ziel ändern, gesammelt übernehmen.
        EN: suggestions grouped by folder; tick, change target, apply together."""
        regeln, vor = self.ordner_stand()
        if not vor:
            self.f._toast(tr("Keine Vorschläge"))
            return
        es = {e.id: e for e in self.f.eintraege}
        ziele = ordner.ziele(self.f.eintraege, regeln)
        modell_ziele = Gtk.StringList.new(ziele)
        seite = Adw.PreferencesPage()
        auswahl: list[tuple[Gtk.CheckButton, Gtk.DropDown, str]] = []
        los_k = Gtk.Button(css_classes=["suggested-action"])

        def zaehlen(*_a):
            k = sum(1 for cb, _d, _i in auswahl if cb.get_active())
            los_k.set_label(ntr("{n} Eintrag einsortieren", "{n} Einträge einsortieren", k).format(n=zahl_text(k)))
            los_k.set_sensitive(k > 0 and self.darf_schreiben and not self.schreibt)

        kopf = Adw.PreferencesGroup(description=GLib.markup_escape_text(tr(
            "Vorschläge für Einträge ohne Ordner (Import-Ordner zählen mit). Haken weg = bleibt, wo er ist; "
            "rechts lässt sich ein anderer Ordner wählen. Fehlende Ordner werden angelegt. Die Regeln dafür "
            "lassen sich unter „Ordner-Regeln“ anpassen.")))
        seite.add(kopf)
        je_ordner: dict[str, list] = {}
        for i, o in vor.items():
            if i in es:
                je_ordner.setdefault(o, []).append(es[i])
        for o in [z for z in ziele if z in je_ordner]:
            liste = sorted(je_ordner[o], key=lambda e: (e.name.lower(), e.benutzer.lower()))
            g = Adw.PreferencesGroup()
            g.set_title(GLib.markup_escape_text(f"{o} ({len(liste)})"))   # Gruppentitel ist Markup
            alle = Gtk.Button(label=tr("alle abwählen"), css_classes=["flat"], valign=Gtk.Align.CENTER)
            g.set_header_suffix(alle)
            haken = []
            for e in liste:
                cb = Gtk.CheckButton(active=True, valign=Gtk.Align.CENTER)
                dd = Gtk.DropDown(model=modell_ziele, selected=ziele.index(o), valign=Gtk.Align.CENTER)
                unter = " · ".join(x for x in (e.benutzer, (e.hosts or [""])[0], e.ordner) if x)
                r = textzeile(Adw.ActionRow, title=e.name or "–", subtitle=unter, activatable_widget=cb)
                r.add_prefix(cb)
                r.add_suffix(dd)
                g.add(r)
                cb.connect("toggled", zaehlen)
                auswahl.append((cb, dd, e.id))
                haken.append(cb)

            def umschalten(knopf, haken=haken):
                an = knopf.get_label() == tr("alle auswählen")
                for cb in haken:
                    cb.set_active(an)
                knopf.set_label(tr("alle abwählen") if an else tr("alle auswählen"))
            alle.connect("clicked", umschalten)
            seite.add(g)
        zaehlen()
        dlg = self._dialog(tr("Ordner einsortieren"), seite, los_k)
        gen = self._gen

        def los(*_a):
            zuordnung = {i: ziele[dd.get_selected()] for cb, dd, i in auswahl
                         if cb.get_active() and dd.get_selected() < len(ziele)}
            dlg.close()
            if not zuordnung or not self._gueltig(gen):
                return
            if self.schreibt:
                self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
                return
            ziel = self._ziel()

            def arbeit(abbruch):
                return [ziel.ordner_zuordnen(zuordnung, pruefen=abbruch.schritt)]
            self._ausfuehren(ziel, arbeit, lambda _a: None, lambda _t: None, gesamt=len(zuordnung),
                             titel=tr("Sortiere in Ordner ein …"))
        los_k.connect("clicked", los)
        dlg.present(self.f)

    def leere_ordner_zeigen(self):
        """Leere Ordner frisch lesen, anzeigen, angehakte löschen (beim Löschen wird noch einmal geprüft).
        EN: read empty folders fresh, show them, delete ticked ones (re-checked when deleting)."""
        if self.schreibt or not self.darf_schreiben:
            self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal") if self.schreibt else
                          tr("Zum Aufräumen diesen Tresor unter „Andere Speicher“ als Haupttresor festlegen"))
            return
        if getattr(self, "_leere_suche", None) == self._gen:
            return                                     # Doppelklick: Suche läuft schon
        gen = self._leere_suche = self._gen
        ziel = self._ziel()

        def da(leer):
            self._leere_suche = None
            if not self._gueltig(gen):
                return
            if leer:
                self._leere_ordner_dialog(ziel, leer, gen)
            else:
                self.f._toast(tr("Keine leeren Ordner"))

        def fehler(e):
            self._leere_suche = None
            if self._gueltig(gen):
                self.f._toast(str(e) if isinstance(e, schreiben.BwFehler) else tr("Ordner lesen fehlgeschlagen"))
        self.f._bw(ziel.leere_ordner, da, fehler)

    def _leere_ordner_dialog(self, ziel, leer: list[tuple[str, str]], gen):
        seite = Adw.PreferencesPage()
        text = tr("In diesen Ordnern liegt kein Eintrag. Haken weg = Ordner bleibt. "
                  "Ein Ordner mit Unterordnern verschwindet nur, wenn diese auch gelöscht werden.")
        if isinstance(ziel, schreiben.Schreiber):
            text += "\n" + tr("Einträge im Papierkorb zählen mit. Archivierte Einträge zeigt Bitwarden nur Konten, die archivieren dürfen. Wer früher "
                              "archiviert hat und es jetzt nicht mehr darf, sollte hier vorsichtig sein.")
        g = Adw.PreferencesGroup(description=GLib.markup_escape_text(text))
        seite.add(g)
        los_k = Gtk.Button(css_classes=["destructive-action"])
        auswahl = []

        def zaehlen(*_a):
            k = sum(1 for cb, _i in auswahl if cb.get_active())
            los_k.set_label(ntr("{n} Ordner löschen", "{n} Ordner löschen", k).format(n=zahl_text(k)))
            los_k.set_sensitive(k > 0)
        for i, pfad in leer:
            cb = Gtk.CheckButton(active=True, valign=Gtk.Align.CENTER)
            r = textzeile(Adw.ActionRow, title=pfad or "–", activatable_widget=cb)
            r.add_prefix(cb)
            cb.connect("toggled", zaehlen)
            g.add(r)
            auswahl.append((cb, i))
        zaehlen()
        dlg = self._dialog(tr("Leere Ordner"), seite, los_k, breite=560, hoehe=560)

        def los(*_a):
            ids = [i for cb, i in auswahl if cb.get_active()]
            dlg.close()
            if not ids or not self._gueltig(gen):
                return
            if self.schreibt:
                self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
                return
            self._ausfuehren(ziel, lambda abbruch: [ziel.leere_ordner_loeschen(ids, pruefen=abbruch.schritt)],
                             lambda _a: None, lambda _t: None, gesamt=len(ids), titel=tr("Lösche leere Ordner …"))
        los_k.connect("clicked", los)
        dlg.present(self.f)

    def ordner_regeln_bearbeiten(self):
        """Regeln: Ordner + Erkennungsmerkmale. Standorte = eigene Regeln mit Adressbereich/Hostnamen.
        EN: rules: folder + match patterns. Locations = own rules with address range/host names."""
        regeln = ordner.regeln_aus(self.allgemein.ordner_regeln)
        seite = Adw.PreferencesPage()
        hilfe = Adw.PreferencesGroup(description=GLib.markup_escape_text(tr(
            "Je Regel ein Ordner und Erkennungsmerkmale, mit Komma getrennt: eine Domain (sparkasse.de), "
            "ein Adressbereich (192.168.10.0/24), ein Wort in Adresse oder Name (bank) oder @lokal für alle "
            "Heimnetz-Adressen. Genauere Treffer gewinnen: Domain und Adressbereich vor Wort vor @lokal.\n"
            "Standorte: eigene Regel je Standort, z. B. Ordner „Heimnetz & Geräte/Zuhause“ mit dem "
            "Adressbereich und den Hostnamen dort. „/“ im Ordnernamen ergibt einen Unterordner.")))
        seite.add(hilfe)
        g = Adw.PreferencesGroup(title=tr("Regeln"))
        neu_k = Gtk.Button(label=tr("Regel hinzufügen"), css_classes=["flat"], valign=Gtk.Align.CENTER)
        g.set_header_suffix(neu_k)
        seite.add(g)
        zeilen_liste: list[tuple[Adw.ExpanderRow, Adw.EntryRow, Adw.EntryRow]] = []

        def zeile(r: ordner.Regel, offen=False):
            ex = textzeile(Adw.ExpanderRow, title=r.ordner or tr("Neue Regel"),
                           subtitle=", ".join(r.muster[:6]) + (" …" if len(r.muster) > 6 else ""))
            ex.set_expanded(offen)
            name = Adw.EntryRow(use_markup=False)
            name.set_title(tr("Ordner"))
            name.set_text(r.ordner)
            muster = Adw.EntryRow(use_markup=False)
            muster.set_title(tr("Erkennung (mit Komma getrennt)"))
            muster.set_text(", ".join(r.muster))
            name.connect("changed", lambda w: ex.set_title(w.get_text() or tr("Neue Regel")))
            weg = Gtk.Button(icon_name="user-trash-symbolic", css_classes=["flat"], valign=Gtk.Align.CENTER,
                             tooltip_text=tr("Regel entfernen"))
            ex.add_suffix(weg)
            ex.add_row(name)
            ex.add_row(muster)
            g.add(ex)
            eintrag = (ex, name, muster)
            zeilen_liste.append(eintrag)

            def entfernen(*_a):
                g.remove(ex)
                zeilen_liste.remove(eintrag)
            weg.connect("clicked", entfernen)

        for r in regeln:
            zeile(r)
        neu_k.connect("clicked", lambda *_: zeile(ordner.Regel("", []), offen=True))
        zurueck = Adw.PreferencesGroup()
        zk = Gtk.Button(label=tr("Grundauswahl wiederherstellen"), halign=Gtk.Align.START, css_classes=["flat"])
        zurueck.add(zk)
        seite.add(zurueck)
        speichern_k = Gtk.Button(label=tr("Speichern"), css_classes=["suggested-action"])
        dlg = self._dialog(tr("Ordner-Regeln"), seite, speichern_k)

        def grundauswahl(*_a):
            frage = Adw.AlertDialog(heading=tr("Grundauswahl wiederherstellen?"),
                                    body=tr("Eigene Regeln und Änderungen gehen dabei verloren."))
            frage.add_response("nein", tr("Abbrechen"))
            frage.add_response("ja", tr("Wiederherstellen"))
            frage.set_response_appearance("ja", Adw.ResponseAppearance.DESTRUCTIVE)

            def antwort(_d, r):
                if r == "ja":
                    self.allgemein.ordner_regeln = []
                    self.allgemein.speichern()
                    dlg.close()
                    self._ordner_geaendert()
            frage.connect("response", antwort)
            frage.present(dlg)
        zk.connect("clicked", grundauswahl)

        def speichern(*_a):
            daten = []
            for _ex, name, muster in zeilen_liste:
                o = name.get_text().strip().strip("/")
                m = [x.strip() for x in muster.get_text().split(",") if x.strip()]
                if o:
                    daten.append({"ordner": o, "muster": m})
            # alle gelöscht = bewusst keine Regeln (leer hieße sonst „Grundauswahl“)
            self.allgemein.ordner_regeln = daten or [{"ordner": "", "muster": []}]
            self.allgemein.speichern()
            dlg.close()
            self._ordner_geaendert()
        speichern_k.connect("clicked", speichern)
        dlg.present(self.f)

    def _ordner_geaendert(self):
        if self.f._auf_uebersicht and self.f.ausgewaehlt is None and self.f.bw.entsperrt:
            self.f._uebersicht_zeigen()

    # ------------------------------------------------------------------ Aufräumen
    def _plan(self, q) -> aufraeumen.Plan:
        return aufraeumen.planen(q.schluessel, self.ergebnis.funde if self.ergebnis else [], self.f.eintraege,
                                 self._ignoriert, self.geblieben)

    def _aufraeumen_gruppe(self, seite):
        """Je Nebenspeicher die Schritte Fehlendes → Neueres → Doppeltes löschen.
        EN: per store the steps missing → newer → delete duplicates."""
        g = Adw.PreferencesGroup(
            title=tr("Nebenspeicher aufräumen"),
            description=tr("Je Speicher von oben nach unten: erst Fehlendes und Neueres in den Haupttresor holen, "
                           "dann dort löschen, was doppelt ist. Jeder Schritt zeigt vorher, was passiert, und fragt nach."))
        da = False
        for q in self.quellen or []:
            plan = self._plan(q)
            if not plan.leer or self._aufloesbar(q):
                g.add(self._aufraeumen_zeile(q, plan))
                da = True
        if da:
            seite.add(g)

    def _aufraeumen_zeile(self, q, p: aufraeumen.Plan) -> Adw.ExpanderRow:
        fehlt, neuer, doppelt, veraltet = len(p.fehlt), len(p.neuer), len(p.doppelt), len(p.veraltet)
        teile = []
        if fehlt:
            teile.append(ntr("{n} fehlt im Haupttresor", "{n} fehlen im Haupttresor", fehlt).format(n=fehlt))
        if neuer:
            teile.append(ntr("{n} neuer", "{n} neuer", neuer).format(n=neuer))
        if doppelt:
            teile.append(ntr("{n} doppelt", "{n} doppelt", doppelt).format(n=doppelt))
        if veraltet:
            teile.append(ntr("{n} veraltet", "{n} veraltet", veraltet).format(n=veraltet))
        if p.zu_klaeren:
            teile.append(ntr("{n} zu klären", "{n} zu klären", p.zu_klaeren).format(n=p.zu_klaeren))
        aufgeloest = self._aufgeloest_am(q)
        if aufgeloest and p.leer:
            teile.append(tr("Aufgelöst am {datum}").format(datum=aufgeloest))
        elif aufgeloest:
            teile.insert(0, tr("Am {datum} aufgelöst, jetzt stehen hier wieder Zugänge").format(datum=aufgeloest))
        if p.bleibt and not teile:
            n = sum(p.bleibt.values())
            teile.append(ntr("{n} Zugang bleibt hier stehen", "{n} Zugänge bleiben hier stehen", n).format(n=n))
        r = textzeile(Adw.ExpanderRow, title=q.name, subtitle=" · ".join(teile) or tr("Aufgeräumt"),
                      expanded=self._offen.get(q.schluessel, p.offen or bool(p.zu_klaeren)))
        r.add_prefix(Gtk.Image(icon_name=QUELL_ICON.get(q.art, "folder-symbolic")))
        r.connect("notify::expanded", lambda w, _p: self._offen.__setitem__(q.schluessel, w.get_expanded()))

        def schritt(titel: str, text: str, knoepfe: list, offen: int = 0):
            """knoepfe: (Beschriftung, CSS-Klasse, Aktion); keine = nichts zu tun; offen: erst zu klären"""
            z = textzeile(Adw.ActionRow, title=titel, subtitle=text if knoepfe else
                          ntr("{n} ist erst zu klären, siehe unten", "{n} sind erst zu klären, siehe unten", offen).format(
                              n=offen) if offen else tr("Nichts zu tun"))
            for beschriftung, klasse, aktion in knoepfe:
                k = Gtk.Button(label=beschriftung, valign=Gtk.Align.CENTER, sensitive=not self.schreibt)
                if klasse:
                    k.add_css_class(klasse)
                k.connect("clicked", lambda *_, a=aktion: a())
                z.add_suffix(k)
            if not knoepfe and not offen:
                z.add_suffix(Gtk.Image(icon_name="object-select-symbolic", css_classes=["success"]))
            r.add_row(z)

        schritt(tr("1. Fehlende übernehmen"),
                ntr("{n} Zugang gibt es im Haupttresor noch nicht", "{n} Zugänge gibt es im Haupttresor noch nicht", fehlt).format(n=fehlt),
                [(tr("Übernehmen …"), "suggested-action", lambda: self._sammeln(abgleich.FEHLT, p.fehlt))] if fehlt else [])
        schritt(tr("2. Neuere Passwörter übernehmen"),
                ntr("{n} Passwort ist hier jünger als im Haupttresor", "{n} Passwörter sind hier jünger als im Haupttresor",
                    neuer).format(n=neuer),
                [(tr("Übernehmen …"), "" if fehlt else "suggested-action", lambda: self._sammeln(abgleich.NEUER, p.neuer))]
                if neuer else [], sum(
                    p.bleibt.get(g, 0) for g in (aufraeumen.MEHRDEUTIG, aufraeumen.UEBERHOLT, aufraeumen.NUR_IMPORT)))
        texte = []
        if doppelt:
            texte.append(ntr("{n} Zugang steht genau so im Haupttresor", "{n} Zugänge stehen genau so im Haupttresor",
                             doppelt).format(n=doppelt))
        if veraltet:
            texte.append(ntr("{n} ist hier veraltet (Haupttresor hat ein jüngeres Passwort)",
                             "{n} sind hier veraltet (Haupttresor hat ein jüngeres Passwort)", veraltet).format(n=veraltet))
        knoepfe = []
        if q.art == "keepass" and (verschiebbar := len(self._kandidaten(q, p, UMGANG_MARKIEREN, True))):
            knoepfe.append((tr("Verschieben …"), "", lambda: self.bereinigen_fragen(q, UMGANG_MARKIEREN)))
            if not texte:
                texte.append(ntr("{n} lässt sich nur verschieben, siehe unten", "{n} lassen sich nur verschieben, siehe unten",
                                 verschiebbar).format(n=verschiebbar))
        if doppelt or veraltet:
            knoepfe.append((tr("Löschen …"), "destructive-action", lambda: self.bereinigen_fragen(q, UMGANG_LOESCHEN)))
        schritt(tr("3. Doppelte hier löschen"), " · ".join(texte), knoepfe)
        if self._aufloesbar(q) and not (aufgeloest and p.leer):
            frei = not (fehlt or neuer or doppelt)
            z = textzeile(Adw.ActionRow, title=tr("4. Speicher auflösen"), subtitle=tr(
                "Für immer leeren, wenn du hier keine Passwörter mehr speichern willst. Über den Rest entscheidest du einzeln.")
                if frei else tr("Geht erst, wenn die Schritte 1 bis 3 erledigt sind"), subtitle_lines=0)
            k = Gtk.Button(label=tr("Auflösen …"), valign=Gtk.Align.CENTER, sensitive=frei and not self.schreibt)
            k.connect("clicked", lambda *_: self.aufloesen_fragen(q))
            z.add_suffix(k)
            r.add_row(z)
        b, rueck = next(((b, rk) for b, rk in reversed(self._aufgeloest.get(q.schluessel, [])) if b in self.bereinigt),
                        (None, None))          # mehrere Durchgänge: der letzte zuerst
        if b is not None:
            z = textzeile(Adw.ActionRow, title=tr("Auflösen rückgängig machen"), subtitle=tr(
                "Geht bis zum Sperren. Übernommene Einträge bleiben im Haupttresor."), subtitle_lines=0)
            k = Gtk.Button(label=tr("Rückgängig"), valign=Gtk.Align.CENTER, sensitive=not self.schreibt)
            k.connect("clicked", lambda *_: self._bereinigen_rueck(b, rueck))
            z.add_suffix(k)
            r.add_row(z)
        if q.art == "keepass":
            gruppe = Adw.EntryRow(title=tr("Gruppe für „Verschieben“"), text=self.allgemein.neben(q.schluessel).gruppe,
                                  show_apply_button=True)

            def gruppe_geaendert(row):
                n = self.allgemein.neben(q.schluessel)
                n.gruppe = row.get_text().strip() or n.gruppe
                row.set_text(n.gruppe)      # leer gelassen: bisherige Gruppe bleibt (und steht wieder da)
                self.allgemein.neben_setzen(q.schluessel, n)
                self._spaeter_zeigen()
            gruppe.connect("apply", gruppe_geaendert)
            r.add_row(gruppe)
        if p.bleibt:
            texte = {     # bei jedem neuen Grund auch _REST_GRUND ergänzen
                aufraeumen.IGNORIERT: tr("{n} ignoriert"),
                aufraeumen.OHNE_ADRESSE: tr("{n} ohne Webadresse"),
                aufraeumen.MEHRDEUTIG: tr("{n} neuer, aber im Haupttresor mehrfach oder geteilt – dort erst zusammenführen"),
                aufraeumen.UEBERHOLT: tr("{n} neuer, aber ein anderer Speicher hat ein noch jüngeres Passwort – dort zuerst übernehmen"),
                aufraeumen.NUR_IMPORT: tr("{n} vielleicht neuer, das Datum kann aber nur der Importtag sein – unten in der Liste einzeln entscheiden"),
                aufraeumen.MIT_BEIWERK: tr("{n} mit Zusätzen, die dem Haupttresor fehlen (Notiz, Einmalcode, Feld, Passkey, Anhang oder weitere Adresse)"),
                aufraeumen.GESCHUETZT: tr("{n} geschützt (Programm-Zugang oder geteilter Eintrag)"),
                aufraeumen.UNKLAR: tr("{n} nicht eindeutig (Adresse, Benutzer oder Datum passt nicht genau)"),
            }
            n = sum(p.bleibt.values())
            z = textzeile(Adw.ActionRow, title=ntr("{n} Zugang bleibt hier stehen", "{n} Zugänge bleiben hier stehen",
                                                   n).format(n=n),
                          subtitle="\n".join(texte[k].format(n=a) for k, a in p.bleibt.items()), subtitle_lines=0)
            z.add_css_class("dim-label")
            r.add_row(z)
        return r

    def _kandidaten(self, q, p: aufraeumen.Plan, umgang: str, mit_veralteten: bool) -> list[tuple]:
        """(Fund, ref), die gelöscht bzw. verschoben werden; schon Verschobenes nicht noch einmal."""
        if umgang != UMGANG_MARKIEREN:
            return p.doppelt + (p.veraltet if mit_veralteten else [])
        # beim Verschieben geht nichts verloren: auch, was Zusätze hat, die dem Haupttresor fehlen
        extra = [(f, ref) for f, ref, grund in p.reste if grund == aufraeumen.MIT_BEIWERK]
        alle = p.doppelt + [x for x in extra if x[0].kategorie == abgleich.GLEICH]
        if mit_veralteten:
            alle += p.veraltet + [x for x in extra if x[0].kategorie != abgleich.GLEICH]
        gruppe = self.allgemein.neben(q.schluessel).gruppe
        return [(f, ref) for f, ref in alle if f.gruppen.get((q.schluessel, ref)) != gruppe]

    def bereinigen_fragen(self, q, umgang: str, fehlertext: str = "", veraltete_an: bool = False):
        grund = bereinigen.laeuft(q)
        if grund:
            self.f._toast(grund)
            return
        plan = self._plan(q)
        sicher = self._kandidaten(q, plan, umgang, False)
        alle = self._kandidaten(q, plan, umgang, True)
        veraltet = alle[len(sicher):]
        if not alle:
            return
        markieren = umgang == UMGANG_MARKIEREN
        gruppe = self.allgemein.neben(q.schluessel).gruppe

        def namen(kand):
            return list(dict.fromkeys(f"{f.name or f.anzeige} · {f.benutzer or tr('(ohne Benutzer)')}" for f, _ in kand))
        n = len(sicher)
        text = ""
        haken = None
        if sicher:
            text = (ntr("{n} Zugang aus {quelle} in die Gruppe „{gruppe}“ verschieben:",
                        "{n} Zugänge aus {quelle} in die Gruppe „{gruppe}“ verschieben:", n).format(
                        n=n, quelle=q.name, gruppe=gruppe) if markieren
                    else ntr("{n} Zugang aus {quelle} löschen:", "{n} Zugänge aus {quelle} löschen:", n).format(
                        n=n, quelle=q.name))
            text += "\n" + self._liste(namen(sicher)) + "\n\n"
        if veraltet:
            m = len(veraltet)
            v_text = ntr("{n} veralteter Zugang, der Haupttresor hat ein jüngeres Passwort:",
                         "{n} veraltete Zugänge, der Haupttresor hat jeweils ein jüngeres Passwort:", m).format(n=m)
            if sicher:
                # nur auf Wunsch: das Passwort hier ist ein anderes als im Haupttresor
                haken = Gtk.CheckButton(active=veraltete_an, child=Gtk.Label(
                    label=tr("Auch:") + " " + v_text + "\n" + self._liste(namen(veraltet), 5), wrap=True, xalign=0))
            else:
                text = v_text + "\n" + self._liste(namen(veraltet)) + "\n\n"
        text += tr("Vorher wird neu gelesen und mit dem Haupttresor verglichen – nur was dann noch im Tresor steht, "
                   "wird angefasst.")
        ordner = "~/.local/share/tresorwart/sicherungen"
        tage = bereinigen.SICHERUNG_TAGE
        if q.art in ("firefox", "keepass"):
            text += " " + ntr("Eine Sicherung der Datei kommt nach {ordner} und wird nach {n} Tag gelöscht.",
                              "Eine Sicherung der Datei kommt nach {ordner} und wird nach {n} Tagen gelöscht.",
                              tage).format(ordner=ordner, n=tage)
        elif q.art == "schluesselbund":
            text += " " + ntr("Eine Sicherung der Schlüsselbund-Dateien kommt nach {ordner} (nach {n} Tag gelöscht); "
                              "Rückgängig geht hier nicht automatisch.",
                              "Eine Sicherung der Schlüsselbund-Dateien kommt nach {ordner} (nach {n} Tagen gelöscht); "
                              "Rückgängig geht hier nicht automatisch.", tage).format(ordner=ordner, n=tage)
        elif q.art == "chromium":
            text += " " + tr("Rückgängig ist bis zum Sperren möglich (Sicherung nur im Arbeitsspeicher).")
        elif q.art == "bitwarden":
            text += " " + tr("Die Einträge kommen in den Papierkorb des Kontos (30 Tage wiederherstellbar).")
        hinweis = bereinigen.sync_hinweis(q)
        if hinweis:
            text += "\n\n⚠ " + hinweis
        staerke_fn = self.f.staerke_fn
        haupt = self.f.profil
        haupt_client = self.f.bw

        def los(pws):
            pws = dict(pws)
            mit_veralteten = haken.get_active() if haken is not None else not sicher
            # nur die ausdrücklich als veraltet genannten dürfen ein anderes Passwort haben als der Haupttresor
            als_veraltet = {ref for _, ref in veraltet} if mit_veralteten else set()
            refs = list(dict.fromkeys(ref for _, ref in (alle if mit_veralteten else sicher)))
            gen = self._gen
            abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
            self.schreibt = True
            self._spaeter_zeigen()
            self._fortschritt_start(abbruch, tr("Bereinige {quelle} …").format(quelle=q.name), 0)

            def arbeit():
                tresor = []
                try:
                    # Haupttresor frisch holen: anderswo Gelöschtes/Geändertes darf kein Beleg sein
                    haupt_client.synchronisieren()
                    tresor = modell.aus_bw_liste(haupt_client.eintraege(), lambda _pw, _h: 0)
                    self.allgemein.pw_daten_anwenden(tresor)
                    return bereinigen.bereinigen(q, refs, umgang, gruppe, tresor, staerke_fn,
                                                 pws.get(q.schluessel), als_veraltet, abbruch, haupt)
                finally:
                    pws.clear()
                    tresor.clear()

            def ende():
                if self._aktion_abbruch is abbruch:
                    self._aktion_abbruch = None
                    self.schreibt = False
                    self.f.fortschritt.beenden()

            def fertig(b):
                ende()
                if not self._gueltig(gen):
                    b.vergessen()
                    return
                weg = set(b.refs)
                self.geblieben |= {(q.schluessel, ref) for ref in b.abgelehnt}
                text = b.text
                if b.abgelehnt and weg:
                    text += " · " + ntr("{n} blieb stehen (nicht eindeutig)", "{n} blieben stehen (nicht eindeutig)",
                                        len(b.abgelehnt)).format(n=len(b.abgelehnt))
                rueck = self._refs_entfernen(q, weg)
                if b.rueckgaengig_moeglich:
                    self.bereinigt.append(b)
                    toast = toast_text(text, button_label=tr("Rückgängig"), timeout=10)
                    toast.connect("button-clicked", lambda *_: self._bereinigen_rueck(b, rueck))
                    self.f.toasts.add_toast(toast)
                else:
                    self.f._toast(text)
                self._spaeter_zeigen()

            def fehler(e):
                ende()
                if not self._gueltig(gen):
                    return
                if isinstance(e, fremdquellen.HauptpasswortNoetig):
                    self.mit_hp.add(q.schluessel)
                    self.bereinigen_fragen(q, umgang, str(e), haken is not None and mit_veralteten)
                else:
                    self.f._toast(str(e) if isinstance(e, (fremdquellen.QuelleFehler, schreiben.BwFehler))
                                  else tr("Bereinigen fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
                self._spaeter_zeigen()
            self.f._bw(arbeit, fertig, fehler)
        # Übersetzer: Knöpfe im Bestätigungsdialog („Verschieben“ in eine KeePass-Gruppe, „Löschen“ der Zugänge)
        self._bestaetigen(tr("{quelle} aufräumen?").format(quelle=q.name), text, self._pw_quellen([q]), los,
                          tr("Verschieben") if markieren else tr("Löschen"), fehlertext, haken, loescht=not markieren)

    def _refs_entfernen(self, q, weg: set[str]):
        """Gelöschtes aus dem Ergebnis nehmen; gibt die Funktion fürs Rückgängigmachen zurück."""
        alt = []
        for f in list(self.ergebnis.funde if self.ergebnis else []):
            rest = [(k, r) for (k, r) in f.fundstellen if not (k == q.schluessel and r in weg)]
            if len(rest) != len(f.fundstellen):
                entfernt = [x for x in f.fundstellen if x not in rest]
                alt.append((f, entfernt, q.name in f.quellen))
                f.fundstellen = rest
                if not any(k == q.schluessel for k, _ in rest) and q.name in f.quellen:
                    f.quellen.remove(q.name)
                if not rest:
                    self.ergebnis.funde.remove(f)
        erg_damals = self.ergebnis

        def rueck():
            if self.ergebnis is not erg_damals:        # inzwischen neu verglichen
                return
            for f, entfernt, hatte_quelle in alt:      # nur das Eigene zurück
                f.fundstellen += [x for x in entfernt if x not in f.fundstellen]
                if hatte_quelle and q.name not in f.quellen:
                    f.quellen.append(q.name)
                if f not in self.ergebnis.funde:
                    self.ergebnis.funde.append(f)
        return rueck

    # --- Speicher auflösen
    def _aufloesbar(self, q) -> bool:
        """Nur Browser, und nur wenn der Haupttresor Ordner hat und beliebig viele Einträge je Seite erlaubt."""
        return q.art in aufloesen.ARTEN and q.schluessel in self.gelesen and self.f.profil.art in (ART_BITWARDEN, ART_KEEPASS)

    def _aufgeloest_am(self, q) -> str:
        try:
            return f"{date.fromisoformat(self.allgemein.neben(q.schluessel).aufgeloest):%d.%m.%Y}"
        except (TypeError, ValueError):
            return ""

    def _aufgeloest_setzen(self, q, wert: str):
        n = self.allgemein.neben(q.schluessel)
        n.aufgeloest = wert
        try:
            self.allgemein.neben_setzen(q.schluessel, n)
        except OSError:
            self.f._toast(tr("Einstellungen lassen sich nicht speichern"))

    def _reste_liste(self, reste: list[tuple]) -> Gtk.Widget:
        """reste: (Rest, Grund). Je Zeile „Behalten“ oder „Löschen“, oben für alle auf einmal."""
        # Übersetzer: Auswahl je Zugang beim Auflösen eines Browsers
        wahl = [tr("Behalten"), tr("Löschen")]
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        felder = []
        if len(reste) > 1:
            kopf = Gtk.Box(spacing=6, halign=Gtk.Align.END)
            for nr, text in enumerate((tr("Alle behalten"), tr("Alle löschen"))):
                k = Gtk.Button(label=text, css_classes=["flat"])
                k.connect("clicked", lambda *_, nr=nr: [w.set_selected(nr) for w in felder])
                kopf.append(k)
            box.append(kopf)
        liste = Gtk.ListBox(css_classes=["boxed-list"], selection_mode=Gtk.SelectionMode.NONE)
        for rest, grund in reste:
            f = rest.fund
            z = textzeile(Adw.ActionRow, title=f.name or f.anzeige, subtitle=" · ".join(
                [f.benutzer or tr("(ohne Benutzer)"), _REST_GRUND.get(grund, "")]), subtitle_lines=0)
            w = Gtk.DropDown.new_from_strings(wahl)
            w.set_valign(Gtk.Align.CENTER)
            w.set_selected(0 if rest.behalten else 1)
            w.connect("notify::selected", lambda d, _p, rest=rest: setattr(rest, "behalten", d.get_selected() == 0))
            z.add_suffix(w)
            felder.append(w)
            liste.append(z)
        roll = Gtk.ScrolledWindow(child=liste, hscrollbar_policy=Gtk.PolicyType.NEVER, propagate_natural_height=True,
                                  max_content_height=320)
        box.append(roll)
        return box

    def aufloesen_fragen(self, q, fehlertext: str = "", bisher: dict[str, bool] | None = None, sync_aus: bool = False):
        """bisher: ref → behalten (nach falschem Hauptpasswort dieselbe Auswahl wieder zeigen)"""
        grund = bereinigen.laeuft(q)
        if grund:
            self.f._toast(grund)
            return
        p = self._plan(q)
        if p.fehlt or p.neuer or p.doppelt or not self._aufloesbar(q):
            self.f._toast(tr("Geht erst, wenn die Schritte 1 bis 3 erledigt sind"))
            return
        je_fund: dict[int, tuple] = {}
        for f, ref, warum in p.reste + [(f, ref, "veraltet") for f, ref in p.veraltet]:
            if id(f) in je_fund:
                je_fund[id(f)][0].refs.append(ref)
            else:
                je_fund[id(f)] = (aufloesen.Rest(f, [ref], (bisher or {}).get(ref, True),
                                                 self._reste.get((q.schluessel, ref), "")), warum)
        reste = [r for r, _ in je_fund.values()]
        n = sum(len(r.refs) for r in reste)
        browser = q.name.split(" (")[0]
        # Übersetzer: Name des Ordners im Haupttresor für Zugänge aus einem aufgelösten Browser, z. B. „Aus Vivaldi“
        ordner_name = tr("Aus {browser}").format(browser=browser).replace("/", "-")
        if reste:
            text = (ntr("{n} Zugang steht noch dort.", "{n} Zugänge stehen noch dort.", n).format(n=n) + " "
                    + tr("„Behalten“ legt einen neuen Eintrag in „{konto}“ an, Ordner „{ordner}“. Danach wird dort "
                         "alles gelöscht, auch was auf „Löschen“ steht.").format(konto=self.f.profil.titel, ordner=ordner_name)
                    + "\n\n" + (tr("Rückgängig ist bis zum Sperren möglich (Sicherung nur im Arbeitsspeicher).")
                                if q.art == "chromium" else
                                ntr("Eine Sicherung der Datei kommt nach {ordner} und wird nach {n} Tag gelöscht.",
                                    "Eine Sicherung der Datei kommt nach {ordner} und wird nach {n} Tagen gelöscht.",
                                    bereinigen.SICHERUNG_TAGE).format(ordner="~/.local/share/tresorwart/sicherungen",
                                                                      n=bereinigen.SICHERUNG_TAGE)))
        else:
            text = tr("Es wird noch einmal nachgesehen, ob dort wirklich nichts mehr steht.")
        text += " " + tr("Lesezeichen, Verlauf und das Profil selbst bleiben.")
        extra = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        if reste:
            extra.append(self._reste_liste(list(je_fund.values())))
        haken = None
        hinweis = bereinigen.sync_hinweis(q)
        if hinweis and reste:
            text += "\n\n⚠ " + tr("In diesem Browser ist ein Konto zum Synchronisieren angemeldet. Solange es auch "
                                  "Passwörter abgleicht, können gelöschte zurückkommen. Bitte dort zuerst ausschalten "
                                  "und den Browser wieder schließen.")
            haken = Gtk.CheckButton(active=sync_aus, child=Gtk.Label(
                label=tr("Passwörter werden dort nicht mehr synchronisiert"), wrap=True, xalign=0))
            extra.append(haken)
        ziel, client, haupt, staerke_fn = self._ziel(), self.f.bw, self.f.profil, self.f.staerke_fn

        def los(pws):
            pw = pws.get(q.schluessel)
            wahl = {ref: r.behalten for r in reste for ref in r.refs}
            if haken is not None and not haken.get_active():      # Enter im Passwortfeld umgeht den Knopf
                self.aufloesen_fragen(q, tr("Bitte zuerst den Abgleich der Passwörter im Browser ausschalten."), wahl)
                return
            neu = [r for r in reste if r.behalten]
            if neu and not self._alter_merken([((domains.host_aus_uri(r.fund.uri) or "", r.fund.benutzer), r.fund.pw_sha1,
                                                r.fund.geaendert, r.fund.datum_belegt) for r in neu]):
                return
            gen = self._gen
            abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
            self.schreibt = True
            self._spaeter_zeigen()
            self._fortschritt_start(abbruch, tr("Löse {quelle} auf …").format(quelle=q.name), len(neu))

            def ende():
                if self._aktion_abbruch is abbruch:
                    self._aktion_abbruch = None
                    self.schreibt = False
                    self.f.fortschritt.beenden()

            def uebernommene_merken() -> int:
                for r in neu:
                    if r.neu_id:
                        self._reste.update({(q.schluessel, ref): r.neu_id for ref in r.refs})
                return sum(1 for r in neu if r.neu_id)

            def fertig(erg):
                ende()
                if not self._gueltig(gen):
                    if erg.bereinigt is not None:
                        erg.bereinigt.vergessen()
                    self._ausfall_melden(gen, sum(1 for r in neu if r.neu_id))
                    return
                uebernommene_merken()
                self._aufgeloest_melden(q, erg)
                if neu:
                    self._neu_einlesen(gen)
                self._spaeter_zeigen()

            def fehler(e):
                ende()
                if not self._gueltig(gen):
                    self._ausfall_melden(gen, sum(1 for r in neu if r.neu_id))
                    return
                m = uebernommene_merken()
                if isinstance(e, fremdquellen.HauptpasswortNoetig):
                    self.mit_hp.add(q.schluessel)
                    self.aufloesen_fragen(q, str(e), wahl, haken is not None)
                else:
                    grund = (str(e) if isinstance(e, (fremdquellen.QuelleFehler, schreiben.BwFehler))
                             else tr("Auflösen fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
                    if m:
                        grund += " · " + ntr("{n} Zugang ist schon im Haupttresor", "{n} Zugänge sind schon im Haupttresor",
                                             m).format(n=m)
                    self.f._toast(grund)
                if m:
                    self._neu_einlesen(gen)
                self._spaeter_zeigen()
            self.f._bw(lambda: aufloesen.aufloesen(q, reste, ziel, client, haupt, ordner_name, staerke_fn, pw, abbruch,
                                                   self.allgemein.pw_daten_anwenden), fertig, fehler)
        d = self._bestaetigen(tr("{quelle} auflösen?").format(quelle=q.name), text, self._pw_quellen([q]), los,
                              tr("Auflösen"), fehlertext, extra, loescht=True)
        if haken is not None:
            d.set_response_enabled("los", haken.get_active())
            haken.connect("toggled", lambda h: d.set_response_enabled("los", h.get_active()))

    def _aufgeloest_melden(self, q, erg):
        b = erg.bereinigt
        rueck_ui = None
        if b is not None:
            self.geblieben |= {(q.schluessel, ref) for ref in b.abgelehnt}
            rueck_ui = self._refs_entfernen(q, set(b.refs))
            if b.rueckgaengig_moeglich:
                self.bereinigt.append(b)

        def rueck():
            if rueck_ui is not None:
                rueck_ui()
            self._aufgeloest_setzen(q, "")
        if b is not None and b.rueckgaengig_moeglich:
            self._aufgeloest.setdefault(q.schluessel, []).append((b, rueck))
        if erg.rest == 0:
            self._aufgeloest_setzen(q, date.today().isoformat())
            titel = tr("{quelle} ist aufgelöst").format(quelle=q.name)
            text = tr("Dort steht kein Passwort mehr. Damit das so bleibt:") + "\n\n" + (
                tr("• In Firefox unter „Einstellungen → Datenschutz & Sicherheit → Passwörter“ das Speichern ausschalten.")
                if q.art == "firefox" else
                tr("• In den Einstellungen des Browsers unter „Passwörter“ (Passwortmanager) das Speichern ausschalten.")
            ) + "\n" + tr("• Zum Ausfüllen dort die Erweiterung deines Haupttresors nutzen (Bitwarden bzw. KeePassXC-Browser).")
            text += "\n\n" + tr("Taucht dort später wieder etwas auf, zeigt es der nächste Abgleich.")
        else:
            titel = tr("{quelle} ist noch nicht aufgelöst").format(quelle=q.name)
            text = (b.text + "\n\n" if b is not None else "") + (
                tr("Ob dort noch etwas steht, ließ sich nicht sicher feststellen. Bitte neu einlesen.") if erg.rest is None
                else ntr("{n} Zugang steht noch dort. Bitte neu einlesen.", "{n} Zugänge stehen noch dort. Bitte neu einlesen.",
                         erg.rest).format(n=erg.rest))
        if erg.ohne_passwort:
            text += "\n\n" + ntr("{n} Eintrag ohne Passwort bleibt dort stehen.", "{n} Einträge ohne Passwort bleiben dort stehen.",
                                 erg.ohne_passwort).format(n=erg.ohne_passwort)
        d = Adw.AlertDialog(heading=titel, body=text)
        if b is not None and b.rueckgaengig_moeglich:
            d.add_response("rueck", tr("Rückgängig"))
        d.add_response("ok", tr("Fertig"))
        d.set_default_response("ok")
        d.set_close_response("ok")
        d.connect("response", lambda _d, r: self._bereinigen_rueck(b, rueck) if r == "rueck" else None)
        d.present(self.f)

    def _bereinigen_rueck(self, b, rueck_ui):
        if b not in self.bereinigt or self.schreibt:
            self.f._toast(tr("Rückgängig gerade nicht möglich"))
            return
        gen = self._gen
        self.schreibt = True
        self.f.fortschritt.starten(tr("Mache rückgängig …"))

        def fertig(text):
            self.schreibt = False
            self.f.fortschritt.beenden()
            if self._gueltig(gen):
                self.bereinigt.remove(b)
                rueck_ui()
                self.f._toast(text)
                self._spaeter_zeigen()

        def fehler(e):
            self.schreibt = False
            self.f.fortschritt.beenden()
            if self._gueltig(gen):
                self._spaeter_zeigen()
                self.f._toast(tr("Rückgängig fehlgeschlagen: {grund}").format(grund=e)
                              if isinstance(e, fremdquellen.QuelleFehler)
                              else tr("Rückgängig fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
        self.f._bw(b.rueckgaengig, fertig, fehler)


def _roller(w: Gtk.Widget) -> Gtk.Adjustment:
    """Senkrechte Rollposition der PreferencesPage (sie bringt ihr eigenes Rollfenster mit)."""
    while not isinstance(w, Gtk.ScrolledWindow):
        w = w.get_first_child()
    return w.get_vadjustment()


def _punkt(stufe: str) -> Gtk.Widget:
    from tresorwart.fenster import punkt
    return punkt(stufe)
