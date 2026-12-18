#!/bin/sh
# Installiert Tresorwart für den eigenen Benutzer (ohne sudo).
# Startet aus diesem Ordner – nach Änderungen im Repo ist nichts neu zu installieren.
set -eu
HIER=$(cd "$(dirname "$0")" && pwd)
BIN="$HOME/.local/bin/tresorwart"
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"
cat > "$BIN" <<EOS
#!/bin/sh
export PYTHONPATH="$HIER\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m tresorwart "\$@"
EOS
chmod 755 "$BIN"
sed "s|@BIN@|$BIN|g" "$HIER/data/io.github.Styx85.Tresorwart.desktop.in" > "$HOME/.local/share/applications/io.github.Styx85.Tresorwart.desktop"
# Symbol: groß (scalable), Kleinfassung für 16/32 px, einfarbig (symbolic)
# EN: icon: large (scalable), simplified small version for 16/32 px, monochrome (symbolic)
for d in scalable 32x32 16x16 symbolic; do
    mkdir -p "$HOME/.local/share/icons/hicolor/$d/apps"
    cp "$HIER/data/icons/hicolor/$d/apps/"*.svg "$HOME/.local/share/icons/hicolor/$d/apps/"
done
command -v update-desktop-database >/dev/null && update-desktop-database "$HOME/.local/share/applications" || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" 2>/dev/null || true
# Übersetzungen bauen (gettext); ohne msgfmt bleibt die App einfach Deutsch
# EN: compile translations; without msgfmt the app stays German
if command -v msgfmt >/dev/null; then
    "$HIER/po/aktualisieren.sh" --nur-uebersetzen || echo "Hinweis: Übersetzungen ließen sich nicht bauen"
else
    echo "Hinweis: msgfmt fehlt (Paket gettext) – Übersetzungen werden nicht gebaut"
fi
command -v bw >/dev/null || echo "Hinweis: Bitwarden-CLI fehlt –  sudo pacman -S bitwarden-cli"
python3 -c "import zxcvbn" 2>/dev/null || echo "Hinweis: zxcvbn fehlt –  sudo pacman -S python-zxcvbn"
echo "Installiert: $BIN und Eintrag „Tresorwart“ im App-Menü."
