#!/bin/sh
# Texte aus dem Code ziehen (po/tresorwart.pot), Übersetzungen abgleichen und übersetzen.
# Aufruf: po/aktualisieren.sh            (ohne Abgleich: po/aktualisieren.sh --nur-uebersetzen)
# EN: extract strings, merge translations and compile them.
set -eu
HIER=$(cd "$(dirname "$0")" && pwd)
WURZEL=$(dirname "$HIER")
cd "$WURZEL"
if [ "${1:-}" != "--nur-uebersetzen" ]; then
    # LC_ALL=C: keine übersetzte Warnung zur fehlenden Fehler-Adresse (es gibt keine)
    LC_ALL=C xgettext --language=Python --from-code=UTF-8 --keyword= --keyword=tr --keyword=ntr:1,2 \
        --keyword=ptr:1c,2 --add-comments=Übersetzer: --sort-by-file --package-name=Tresorwart \
        --msgid-bugs-address=https://example.invalid --output=po/tresorwart.pot $(cat po/POTFILES)
    sed -i 's|^"Report-Msgid-Bugs-To: .*|"Report-Msgid-Bugs-To: \\n"|' po/tresorwart.pot
    for po in po/*.po; do
        [ -e "$po" ] || continue
        msgmerge --quiet --update --backup=none --no-fuzzy-matching "$po" po/tresorwart.pot
    done
fi
for sprache in $(cat po/LINGUAS); do
    ziel="tresorwart/locale/$sprache/LC_MESSAGES"
    mkdir -p "$ziel"
    msgfmt --check --output-file="$ziel/tresorwart.mo" "po/$sprache.po"
done
