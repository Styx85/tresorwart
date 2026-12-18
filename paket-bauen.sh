#!/bin/sh
# Baut sdist + Wheel zweimal aus sauberen Kopien (verschiedene Ordner und umask) und bricht ab,
# wenn die Bytes nicht gleich sind. Ergebnis + SHA256SUMS nach $1 (Standard: dist/).
# Quelle: im Git-Repo der Commit HEAD, sonst (entpacktes Quellarchiv) dieser Ordner.
# Zeitstempel: SOURCE_DATE_EPOCH, sonst Commit-Zeit, sonst Zeitstempel von PKG-INFO im Quellarchiv.
# Voraussetzung: Bau-Werkzeuge aus build-requirements.txt im benutzten Python.
# EN: builds sdist + wheel twice from clean copies and fails unless byte-identical. Works in a git
# checkout (uses HEAD) and in an unpacked source archive (uses this folder and PKG-INFO's mtime).
set -eu
HIER=$(cd "$(dirname "$0")" && pwd)
ZIEL=${1:-"$HIER/dist"}
PY=${PYTHON:-python3}
if git -C "$HIER" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git_quelle=1
    if [ -n "$(git -C "$HIER" status --porcelain --untracked-files=no)" ]; then
        echo "Hinweis: nicht committete Änderungen werden nicht mitgebaut (es zählt HEAD)" >&2
    fi
    : "${SOURCE_DATE_EPOCH:=$(git -C "$HIER" log -1 --format=%ct)}"
elif [ -f "$HIER/PKG-INFO" ]; then
    git_quelle=0
    : "${SOURCE_DATE_EPOCH:=$(stat -c %Y "$HIER/PKG-INFO")}"
else
    echo "FEHLER: weder Git-Repo noch Quellarchiv / neither git checkout nor sdist" >&2
    exit 1
fi
export SOURCE_DATE_EPOCH
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for n in 1 2; do
    maske=022; [ "$n" = 2 ] && maske=077
    mkdir "$tmp/quelle$n"
    if [ "$git_quelle" = 1 ]; then
        (umask "$maske" && git -C "$HIER" archive HEAD | tar -x --no-same-permissions -C "$tmp/quelle$n")
    else
        (umask "$maske" && cd "$HIER" && tar -c --exclude=./dist --exclude=./build . \
            | tar -x --no-same-permissions -C "$tmp/quelle$n")
    fi
    (umask "$maske" && cd "$tmp/quelle$n" && "$PY" -m build --no-isolation --outdir "$tmp/paket$n" >/dev/null)
    (cd "$tmp/paket$n" && sha256sum -- *) > "$tmp/summen$n"
done
if ! cmp -s "$tmp/summen1" "$tmp/summen2"; then
    echo "FEHLER: zwei Bauläufe ergeben verschiedene Pakete / builds differ" >&2
    diff "$tmp/summen1" "$tmp/summen2" >&2 || true
    exit 1
fi
mkdir -p "$ZIEL"
rm -f "$ZIEL"/tresorwart-*.whl "$ZIEL"/tresorwart-*.tar.gz "$ZIEL/SHA256SUMS"
cp "$tmp/paket1"/* "$ZIEL/"
cp "$tmp/summen1" "$ZIEL/SHA256SUMS"
echo "reproduzierbar (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH):"
cat "$ZIEL/SHA256SUMS"
