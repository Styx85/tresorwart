"""Inhaltsseite „Andere Speicher“: Haupttresor, Nebenspeicher wählen und einstellen, einlesen,
Ergebnis zeigen und in den Haupttresor überführen.

Ergebnisse enthalten keine Klartext-Passwörter (nur Hashes) und werden beim Sperren verworfen.
Hauptpasswörter von Nebenspeichern werden nur für den einen Lese- bzw. Übernahmevorgang benutzt.
Zum Übernehmen wird der eine Zugang erst nach der Bestätigung frisch aus der Quelle gelesen,
gegen den Prüfwert vom Abgleich geprüft und gleich nach dem Schreiben wieder vergessen.
"""

from __future__ import annotations

from gi.repository import Adw, GLib, Gtk, Pango

from tresorwart import abgleich, bereinigen, fremdquellen, modell, pruefung, schreiben
from tresorwart.zeilen import textzeile, toast_text
from tresorwart.i18n import ntr, tr
from tresorwart.einstellungen import (ART_BITWARDEN, ART_KEEPASS, ARTEN_LOKAL, ARTEN_SCHREIBBAR, UMGANG_LOESCHEN, UMGANG_MARKIEREN, UMGANG_STEHEN,
                                      UMGANG_TEXT, Allgemein, Profil)
from tresorwart.modell import GELB, GRAU, GRUEN, ROT

# Seitentitel; fenster.py/Abgleich erkennen die offene Seite an diesem (übersetzten) Titel
SEITENTITEL = tr("Andere Speicher")

QUELL_ICON = {"firefox": "web-browser-symbolic", "chromium": "web-browser-symbolic",
              "schluesselbund": "dialog-password-symbolic", "keepass": "folder-documents-symbolic",
              "bitwarden": "security-high-symbolic"}


def umgaenge(art: str) -> list[str]:
    """Was nach dem Übernehmen mit dem Eintrag im Nebenspeicher passieren darf."""
    if art == "keepass":
        return [UMGANG_STEHEN, UMGANG_MARKIEREN, UMGANG_LOESCHEN]
    return [UMGANG_STEHEN, UMGANG_LOESCHEN]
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
        self._gen = 0                           # zählt Sperren/Kontowechsel – ältere Ergebnisse verwerfen
        self.bereinigt: list[bereinigen.Bereinigt] = []   # für Rückgängig (Sicherungen im RAM)
        self.mit_veralteten = False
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
        gefunden = [q for q in fremdquellen.finden() if not ist_selber_speicher(q, self.f.profil)]
        # KeePass-Konten vor dem Schlüsselbund
        self.quellen = [q for q in gefunden if q.art != "schluesselbund"] + konten + \
            [q for q in gefunden if q.art == "schluesselbund"]
        self.aktiv = {q.schluessel: alt.get(q.schluessel, True) for q in self.quellen}

    def _quell_zeile(self, q: fremdquellen.Quelle) -> Adw.ExpanderRow:
        r = textzeile(Adw.ExpanderRow, title=q.name, subtitle=self.fehler.get(q.schluessel, ""))
        r.add_prefix(Gtk.Image(icon_name=QUELL_ICON.get(q.art, "folder-symbolic")))
        an = Gtk.Switch(active=self.aktiv.get(q.schluessel, True), valign=Gtk.Align.CENTER,
                        tooltip_text=tr("Beim Abgleich einlesen"))
        an.connect("notify::active", lambda s, _p, k=q.schluessel: self.aktiv.__setitem__(k, s.get_active()))
        r.add_suffix(an)
        neben = self.allgemein.neben(q.schluessel)
        wahl = umgaenge(q.art)
        if neben.umgang not in wahl:
            neben.umgang = UMGANG_STEHEN
        umgang = Adw.ComboRow(title=tr("Nach dem Übernehmen"), model=Gtk.StringList.new([UMGANG_TEXT[u] for u in wahl]),
                              selected=wahl.index(neben.umgang))
        r.add_row(umgang)
        gruppe = None
        if q.art == "keepass":
            gruppe = Adw.EntryRow(title=tr("Gruppe zum Markieren"), text=neben.gruppe, show_apply_button=True)
            gruppe.set_visible(neben.umgang == UMGANG_MARKIEREN)
            r.add_row(gruppe)

        def umgang_geaendert(row, _p):
            n = self.allgemein.neben(q.schluessel)
            n.umgang = wahl[row.get_selected()]
            self.allgemein.neben_setzen(q.schluessel, n)
            self._spaeter_zeigen()      # Gruppe/Hinweis passend ein- oder ausblenden

        def gruppe_geaendert(row):
            n = self.allgemein.neben(q.schluessel)
            n.gruppe = row.get_text().strip() or n.gruppe
            row.set_text(n.gruppe)      # leer gelassen: bisherige Gruppe bleibt (und steht wieder da)
            self.allgemein.neben_setzen(q.schluessel, n)

        umgang.connect("notify::selected", umgang_geaendert)
        if gruppe is not None:
            gruppe.connect("apply", gruppe_geaendert)
        if neben.umgang == UMGANG_LOESCHEN and q.art in ("firefox", "chromium"):
            r.add_row(Adw.ActionRow(title=tr("Bereinigen nur bei geschlossenem Browser"),
                                    subtitle=tr("Vorher wird eine Kopie der Browserdatei angelegt."),
                                    css_classes=["dim-label"]))
        return r

    def verwerfen(self):
        """Beim Sperren: alles vergessen und einen laufenden Lesevorgang abbrechen (Schlüsselbund-
        Abfrage schließen, Firefox-Prozess beenden). „läuft“ bleibt gesetzt, bis der alte Faden
        wirklich fertig ist – so starten nie zwei Lesevorgänge gleichzeitig."""
        if self._abbruch is not None:
            self._abbruch.abbrechen()
        self._gen += 1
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
                           "sofort zu Prüfwerten. Was nach dem Übernehmen mit einem Eintrag passiert, "
                           "lässt sich je Speicher einstellen."))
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
        self.f.split.set_show_content(True)

    # --- Sammel-Übernahme: angehakte oder alle Funde einer Kategorie
    def _sammelbar(self, fund: abgleich.Fund) -> bool:
        if not (self.darf_schreiben and fund.fundstellen and fund.kategorie in SAMMEL_KATEGORIEN):
            return False
        return fund.kategorie == abgleich.FEHLT or len(fund.tresor_ids) == 1

    def _sammel_kopf(self, kat: str, funde: list[abgleich.Fund]) -> Gtk.Widget:
        box = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
        alle = [f for f in funde if self._sammelbar(f) and self._ign(f) not in self.allgemein.ignoriert]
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
        funde = [f for f in funde if self._sammelbar(f) and self._ign(f) not in self.allgemein.ignoriert]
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
            k.connect("clicked", lambda *_: self.f.eintrag_zeigen(fund.tresor_ids[0]))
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
                if len(fund.tresor_ids) == 1:
                    k.set_tooltip_text(tr("Passwort im Haupttresor durch dieses ersetzen (das alte kommt in den Verlauf)"))
                    k.connect("clicked", lambda *_: self.ersetzen_fragen(fund))
                    k.set_sensitive(not self.schreibt)
                else:
                    k.set_tooltip_text(tr("Mehrere passende Einträge – erst die Dubletten zusammenführen"))
                    k.set_sensitive(False)
                r.add_suffix(k)
        if fund.kategorie in (abgleich.FEHLT, abgleich.NEUER, abgleich.ABWEICHEND):
            ign = self._ign(fund) in self.allgemein.ignoriert
            k = Gtk.Button(icon_name="view-reveal-symbolic" if ign else "view-conceal-symbolic",
                           tooltip_text=tr("Wieder anzeigen") if ign else tr("Ignorieren (ausblenden)"),
                           valign=Gtk.Align.CENTER, css_classes=["flat"])
            k.connect("clicked", lambda *_: self._ignorieren(fund, not ign))
            r.add_suffix(k)
        return r

    def _ign(self, fund: abgleich.Fund) -> str:
        return self.allgemein.ignorier_schluessel(fund.ignorier_text)

    def _spaeter_zeigen(self):
        """Seite erst nach dem laufenden Signal neu aufbauen (der auslösende Knopf wird ersetzt)."""
        GLib.idle_add(lambda: (self.zeigen() if self.f.inhalt_titel.get_title() == SEITENTITEL else None,
                               False)[1])

    def _ignorieren(self, fund: abgleich.Fund, an: bool):
        k = self._ign(fund)
        ids = list(self.allgemein.ignoriert)
        if an and k not in ids:
            ids.append(k)
        elif not an and k in ids:
            ids.remove(k)
        self.allgemein.ignoriert = ids
        self.allgemein.speichern()
        if an:
            self.auswahl.pop(id(fund), None)      # ausgeblendet = nicht mehr vorgemerkt
        self._spaeter_zeigen()

    def _sichtbar(self, kat: str) -> list[abgleich.Fund]:
        funde = self.ergebnis.von(kat)
        if self.ignorierte_zeigen or kat in (abgleich.GLEICH, abgleich.OHNE_ADRESSE):
            return funde
        ign = set(self.allgemein.ignoriert)
        return [f for f in funde if self._ign(f) not in ign]

    def _anzahl_ignoriert(self) -> int:
        ign = set(self.allgemein.ignoriert)
        return sum(1 for f in self.ergebnis.funde
                   if f.kategorie in (abgleich.FEHLT, abgleich.NEUER, abgleich.ABWEICHEND)
                   and self._ign(f) in ign)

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
        if self.darf_schreiben:
            self._bereinigen_gruppe(seite)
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
        lauf = self.f.lauf
        tresor = list(self.f.eintraege)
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
                tresor.clear()
                return None
            zaehl = {}
            for fe in fremd:
                zaehl[fe.quelle] = zaehl.get(fe.quelle, 0) + 1
            return abgleich.abgleichen(tresor, fremd), fehler, hp_noetig, zaehl

        def ende():
            if self._abbruch is abbruch:
                self._abbruch = None
                self.laeuft = False
            tresor.clear()

        def sichtbar() -> bool:
            return self.f.inhalt_titel.get_title() == SEITENTITEL and self.f.bw.entsperrt

        def fertig(erg):
            ende()
            if lauf != self.f.lauf or erg is None:
                if sichtbar():
                    self.zeigen()
                return
            self.ergebnis, self.fehler, self.hauptpw_noetig, zaehl = erg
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
            from tresorwart.fenster import im_hintergrund
            im_hintergrund(lambda: self.f.hibp.pruefe(hashes), lecks_da, lambda _e: None)

        def lecks_da(lecks):
            if lauf != self.f.lauf or self.ergebnis is None:
                return
            self.lecks = lecks
            if sichtbar():
                self.zeigen()

        def fehlgeschlagen(e):
            ende()
            if lauf != self.f.lauf:
                return
            self.f._toast(tr("Abgleich fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
            if sichtbar():
                self.zeigen()

        from tresorwart.fenster import im_hintergrund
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
        return self.ziel

    def _gueltig(self, gen: int) -> bool:
        return gen == self._gen and self.f.bw.entsperrt

    def _bestaetigen(self, titel: str, text: str, pw_quellen: list[fremdquellen.Quelle], los, knopf: str,
                     fehlertext: str = "", extra: Gtk.Widget | None = None):
        """Vorschau + Bestätigung; fragt bei Bedarf die Hauptpasswörter der Nebenspeicher ab."""
        d = Adw.AlertDialog(heading=titel, body=(fehlertext + "\n\n" if fehlertext else "") + text)
        d.add_response("abbrechen", tr("Abbrechen"))
        d.add_response("los", knopf)
        d.set_response_appearance("los", Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("los")
        d.set_close_response("abbrechen")
        felder = {}
        if pw_quellen:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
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
            if r == "los" and self._gueltig(gen):
                if self.schreibt:
                    self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
                else:
                    los(pws)
            pws.clear()
        d.connect("response", antwort)
        d.present(self.f)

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

    def _ausfuehren(self, ziel: schreiben.Ziel, arbeit, erledigt, wiederholen, rueck=None):
        """arbeit(abbruch) im bw-Faden; erledigt(ergebnis) danach im Hauptfaden. Alles, was den
        Tresor verändert hat, steht im Journal des Ziels – auch nach einem Fehler gibt es dafür
        Rückgängig. Bei fehlendem/falschem Hauptpasswort ruft es wiederholen(fehlertext) auf."""
        gen = self._gen
        marke = ziel.zaehler
        abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
        self.schreibt = True
        self._spaeter_zeigen()

        def ende():
            if self._aktion_abbruch is abbruch:
                self._aktion_abbruch = None
                self.schreibt = False

        def fertig(erg):
            ende()
            if not self._gueltig(gen):
                return
            erledigt(erg)
            self._rueck_toast(ziel, ziel.seit(marke), rueck, gesamt=ziel.zaehler - marke)
            self._neu_einlesen(gen)

        def fehler(e):
            ende()
            if not self._gueltig(gen):
                return
            teil = getattr(e, "teilweise", None)
            if teil:
                erledigt(teil)
            neu = ziel.seit(marke)
            if neu:
                n = ziel.zaehler - marke
                self._rueck_toast(ziel, neu, rueck,
                                  ntr("{n} geändert, dann abgebrochen", "{n} geändert, dann abgebrochen", n).format(n=n),
                                  gesamt=n)
                self._neu_einlesen(gen)
            if isinstance(e, fremdquellen.HauptpasswortNoetig):
                if getattr(e, "quelle", None):
                    self.mit_hp.add(e.quelle)
                wiederholen(str(e))
            else:
                self.f._toast(str(e) if isinstance(e, (fremdquellen.QuelleFehler, schreiben.BwFehler))
                              else tr("Schreiben fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
            self._spaeter_zeigen()

        self.f._bw(lambda: arbeit(abbruch), fertig, fehler)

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

        def ende():
            if self._aktion_abbruch is abbruch:
                self._aktion_abbruch = None
                self.schreibt = False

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
            else:
                self.f._toast(tr("Rückgängig fehlgeschlagen: {grund}").format(grund=grund))
            self._neu_einlesen(gen)

        self.f._bw(lambda: ziel.rueckgaengig(aktionen), fertig, fehler)

    # --- übernehmen (fehlt im Haupttresor)
    @staticmethod
    def _zugang(f: abgleich.Fund) -> tuple[str, str]:
        return f.anzeige.casefold(), (f.benutzer or "").strip().casefold()

    def _geschwister(self, f: abgleich.Fund) -> list[abgleich.Fund]:
        """Andere Fundstellen derselben Seite + desselben Benutzers (anderes Passwort)."""
        if self.ergebnis is None:
            return []
        return [x for x in self.ergebnis.funde if x is not f and x.kategorie == abgleich.FEHLT
                and self._zugang(x) == self._zugang(f)]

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
            if f.kategorie != abgleich.FEHLT:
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

            def arbeit(abbruch):
                fertig = []
                try:
                    for f, q, ref in stellen:
                        abbruch.pruefen()
                        k = q.klartext(ref, pws.get(q.schluessel), abbruch, pw_sha1=f.pw_sha1)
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
                    pws.clear()
                return fertig

            alt = {}

            def erledigt(paare):
                for f, a in paare:
                    for x in [f, *self._geschwister(f)]:
                        alt.setdefault(id(x), (x, x.kategorie, list(x.tresor_ids)))
                    for x in self._geschwister(f):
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
                             lambda t: self.uebernehmen_fragen([f for f in funde if f.kategorie == abgleich.FEHLT], t),
                             rueck)
        # Übersetzer: Knopf im Bestätigungsdialog, übernimmt die Zugänge in den Haupttresor
        self._bestaetigen(tr("In den Haupttresor übernehmen?"), text, self._pw_quellen(q for _, q, _ in stellen), los,
                          tr("Übernehmen"), fehlertext)

    # --- Passwort ersetzen (anderswo neuer/abweichend)
    def ersetzen_fragen(self, fund: abgleich.Fund, fehlertext: str = ""):
        q, ref = self._fundstelle(fund)
        ziel_e = next((e for e in self.f.eintraege if fund.tresor_ids and e.id == fund.tresor_ids[0]), None)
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
        ziel = self._ziel()

        def los(pws):
            pws = dict(pws)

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
            if f.kategorie != abgleich.NEUER or len(f.tresor_ids) != 1:
                continue
            q, ref = self._fundstelle(f)
            ziel_e = next((e for e in self.f.eintraege if e.id == f.tresor_ids[0]), None)
            if q is None or ziel_e is None or ziel_e.geteilt:
                continue
            stellen.append((f, q, ref, ziel_e))
        # je Tresor-Eintrag nur einmal ersetzen – mit der jüngsten Fundstelle
        # EN: replace each vault entry only once – with the youngest find
        je_eintrag: dict[str, tuple] = {}
        for st in stellen:
            alt = je_eintrag.get(st[3].id)
            if alt is None or (st[0].geaendert and (alt[0].geaendert is None or st[0].geaendert > alt[0].geaendert)):
                je_eintrag[st[3].id] = st
        stellen = list(je_eintrag.values())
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

            def arbeit(abbruch):
                fertig = []
                try:
                    for f, q, ref, ziel_e in stellen:
                        abbruch.pruefen()
                        k = q.klartext(ref, pws.get(q.schluessel), abbruch, pw_sha1=f.pw_sha1)
                        try:
                            abbruch.pruefen()
                            fertig.append((f, ziel.passwort_ersetzen(ziel_e.id, k.passwort, k.uris,
                                                                    erwartet_sha1=ziel_e.pw_sha1)))
                        finally:
                            k.leeren()
                except Exception as e:
                    e.teilweise = fertig
                    raise
                finally:
                    pws.clear()
                return fertig
            vorher = {id(f): (f, f.kategorie, list(f.tresor_ids)) for f, _, _, _ in stellen}

            def erledigt(paare):
                for f, _a in paare:
                    f.kategorie = abgleich.GLEICH
                    self.auswahl.pop(id(f), None)

            def rueck():
                for f, kat, ids in vorher.values():
                    f.kategorie, f.tresor_ids = kat, ids
            self._ausfuehren(ziel, arbeit, erledigt,
                             lambda t: self.ersetzen_mehrere_fragen([f for f, *_ in stellen], t), rueck)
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
        text += " " + tr("Das kann bei vielen Einträgen einige Minuten dauern; Sperren bricht ab.")
        ziel = self._ziel()

        def los(_pws):
            uebersprungen = []

            def arbeit(abbruch):
                fertig = []
                try:
                    for g in gruppen:
                        abbruch.pruefen()
                        try:
                            fertig.append(ziel.zusammenfuehren(g[0].id, [e.id for e in g[1:]], nur_ohne_konflikt=True))
                        except schreiben.VonHandNoetig:
                            uebersprungen.append(g[0].name)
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
            self._ausfuehren(ziel, arbeit, erledigt, lambda t: self.dubletten_sammeln_fragen(gruppen, t))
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
        grid.attach(Gtk.Separator(), 0, 1, n + 2, 1)
        spalte_von = {sid: j for j, (sid, _n, _u) in enumerate(v.spalten)}
        editoren: dict[str, object] = {}          # name/benutzer: Gtk.Entry, notizen: Gtk.TextBuffer
        adress_haken: list[tuple[Gtk.CheckButton, str]] = []

        def erster_wert(key):
            return next((t for t in v.texte.get(key, []) if t), "")

        def vorgabe(key, auswahl):
            if auswahl == "alle":
                return v.notizen_alle
            if auswahl in spalte_von:
                return v.texte[key][spalte_von[auswahl]]
            return v.notizen_alle if key == "notizen" else (v.texte[key][0] or erster_wert(key))
        knoepfe: dict[str, list[tuple[Gtk.CheckButton, str]]] = {}
        zeile_nr = 2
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
                    (next((cb for cb, i in liste if i == behalten.id), None) or liste[0][0]).set_active(True)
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
            zeile_nr += 1
        hinweis = tr("Fett = Werte unterscheiden sich: bitte wählen, was gelten soll. Name, Benutzer und Notizen "
                     "lassen sich rechts unter „Ergebnis“ noch ändern, Adressen ohne Haken fallen weg. Alles andere "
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
            if adress_haken:
                wahl["adressen_weg"] = tuple(u for h, u in adress_haken if not h.get_active())
            dlg.close()
            if not self._gueltig(gen):
                return
            if self.schreibt:
                self.f._toast(tr("Es läuft noch eine Änderung – bitte gleich noch einmal"))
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

    # ------------------------------------------------------------------ Bereinigen
    def _kandidaten(self, q) -> list[tuple[abgleich.Fund, str]]:
        kats = {abgleich.GLEICH} | ({abgleich.ABWEICHEND} if self.mit_veralteten else set())
        neben = self.allgemein.neben(q.schluessel)
        schon = neben.gruppe if neben.umgang == UMGANG_MARKIEREN else None
        return [(f, ref) for f in (self.ergebnis.funde if self.ergebnis else []) if f.kategorie in kats
                for (k, ref) in f.fundstellen if k == q.schluessel and (k, ref) not in f.geschuetzt
                and not (schon and f.gruppen.get((k, ref)) == schon)]

    def _bereinigen_gruppe(self, seite):
        g = Adw.PreferencesGroup(
            title=tr("Nebenspeicher bereinigen"),
            description=tr("Was genau so im Haupttresor steht, kann aus dem Nebenspeicher weg (bzw. bei KeePass in "
                           "eine Gruppe). Vorher wird neu gelesen und verglichen; fehlende oder neuere Zugänge "
                           "bleiben immer stehen."))
        r = Adw.SwitchRow(title=tr("Auch veraltete Zugänge bereinigen"),
                          subtitle=tr("Tresor hat für denselben Zugang ein jüngeres Passwort"), active=self.mit_veralteten)
        r.connect("notify::active", lambda w, _p: (setattr(self, "mit_veralteten", w.get_active()),
                                                    self._spaeter_zeigen()))
        g.add(r)
        da = False
        for q in self.quellen or []:
            kand = self._kandidaten(q)
            if not kand:
                continue
            da = True
            n = len({ref for _, ref in kand})
            umgang = self.allgemein.neben(q.schluessel).umgang
            if umgang not in umgaenge(q.art):
                umgang = UMGANG_STEHEN
            z = textzeile(Adw.ActionRow, title=q.name,
                              subtitle=ntr("{n} Zugang steht im Haupttresor", "{n} Zugänge stehen im Haupttresor",
                                           n).format(n=n) + f" · {UMGANG_TEXT[umgang]}"
                              + (" " + tr("(oben unter Nebenspeicher umstellen)") if umgang == UMGANG_STEHEN else ""))
            z.add_prefix(Gtk.Image(icon_name=QUELL_ICON.get(q.art, "folder-symbolic")))
            if umgang != UMGANG_STEHEN:
                # Übersetzer: Knopf, löscht die Zugänge im Nebenspeicher
                k = Gtk.Button(label=tr("In Gruppe verschieben") if umgang == UMGANG_MARKIEREN else tr("Löschen"),
                               valign=Gtk.Align.CENTER, sensitive=not self.schreibt)
                if umgang == UMGANG_LOESCHEN:
                    k.add_css_class("destructive-action")
                k.connect("clicked", lambda *_, q=q: self.bereinigen_fragen(q))
                z.add_suffix(k)
            g.add(z)
        if da:
            seite.add(g)

    def bereinigen_fragen(self, q, fehlertext: str = ""):
        grund = bereinigen.laeuft(q)
        if grund:
            self.f._toast(grund)
            return
        kand = self._kandidaten(q)
        if not kand:
            return
        neben = self.allgemein.neben(q.schluessel)
        markieren = neben.umgang == UMGANG_MARKIEREN
        refs = list(dict.fromkeys(ref for _, ref in kand))
        namen = list(dict.fromkeys(f"{f.name or f.anzeige} · {f.benutzer or tr('(ohne Benutzer)')}" for f, _ in kand))
        n = len(refs)
        text = (ntr("{n} Zugang aus {quelle} in die Gruppe „{gruppe}“ verschieben:",
                    "{n} Zugänge aus {quelle} in die Gruppe „{gruppe}“ verschieben:", n).format(
                    n=n, quelle=q.name, gruppe=neben.gruppe) if markieren
                else ntr("{n} Zugang aus {quelle} löschen:", "{n} Zugänge aus {quelle} löschen:", n).format(
                    n=n, quelle=q.name))
        text += "\n" + self._liste(namen)
        text += "\n\n" + tr("Vorher wird neu gelesen und mit dem Haupttresor verglichen – nur was dann noch genau so "
                             "im Tresor steht, wird angefasst.")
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
        mit_veralteten = self.mit_veralteten
        haupt = self.f.profil
        haupt_client = self.f.bw

        def los(pws):
            pws = dict(pws)
            gen = self._gen
            abbruch = self._aktion_abbruch = fremdquellen.Abbruch()
            self.schreibt = True
            self._spaeter_zeigen()

            def arbeit():
                tresor = []
                try:
                    # Haupttresor frisch holen: anderswo Gelöschtes/Geändertes darf kein Beleg sein
                    haupt_client.synchronisieren()
                    tresor = modell.aus_bw_liste(haupt_client.eintraege(), lambda _pw, _h: 0)
                    return bereinigen.bereinigen(q, refs, neben.umgang, neben.gruppe, tresor, staerke_fn,
                                                 pws.get(q.schluessel), mit_veralteten, abbruch, haupt)
                finally:
                    pws.clear()
                    tresor.clear()

            def ende():
                if self._aktion_abbruch is abbruch:
                    self._aktion_abbruch = None
                    self.schreibt = False

            def fertig(b):
                ende()
                if not self._gueltig(gen):
                    b.vergessen()
                    return
                weg = set(b.refs)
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
                if b.rueckgaengig_moeglich:
                    self.bereinigt.append(b)
                    toast = toast_text(b.text, button_label=tr("Rückgängig"), timeout=10)
                    toast.connect("button-clicked", lambda *_: self._bereinigen_rueck(b, rueck))
                    self.f.toasts.add_toast(toast)
                else:
                    self.f._toast(b.text)
                self._spaeter_zeigen()

            def fehler(e):
                ende()
                if not self._gueltig(gen):
                    return
                if isinstance(e, fremdquellen.HauptpasswortNoetig):
                    self.mit_hp.add(q.schluessel)
                    self.bereinigen_fragen(q, str(e))
                else:
                    self.f._toast(str(e) if isinstance(e, (fremdquellen.QuelleFehler, schreiben.BwFehler))
                                  else tr("Bereinigen fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
                self._spaeter_zeigen()
            self.f._bw(arbeit, fertig, fehler)
        # Übersetzer: Knöpfe im Bestätigungsdialog („Verschieben“ in eine KeePass-Gruppe, „Löschen“ der Zugänge)
        self._bestaetigen(tr("{quelle} bereinigen?").format(quelle=q.name), text, self._pw_quellen([q]), los,
                          tr("Verschieben") if markieren else tr("Löschen"), fehlertext)

    def _bereinigen_rueck(self, b, rueck_ui):
        if b not in self.bereinigt or self.schreibt:
            self.f._toast(tr("Rückgängig gerade nicht möglich"))
            return
        gen = self._gen
        self.schreibt = True

        def fertig(text):
            self.schreibt = False
            if self._gueltig(gen):
                self.bereinigt.remove(b)
                rueck_ui()
                self.f._toast(text)
                self._spaeter_zeigen()

        def fehler(e):
            self.schreibt = False
            if self._gueltig(gen):
                self.f._toast(tr("Rückgängig fehlgeschlagen: {grund}").format(grund=e)
                              if isinstance(e, fremdquellen.QuelleFehler)
                              else tr("Rückgängig fehlgeschlagen ({fehler})").format(fehler=type(e).__name__))
        self.f._bw(b.rueckgaengig, fertig, fehler)


def _punkt(stufe: str) -> Gtk.Widget:
    from tresorwart.fenster import punkt
    return punkt(stufe)
