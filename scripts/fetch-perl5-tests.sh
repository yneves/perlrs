#!/usr/bin/env bash
set -euo pipefail

DEST="${1:-.perl5-tests}"
TAG="v5.34.1"

if [ -d "$DEST/t/base" ] && [ -d "$DEST/t/cmd" ] && [ -d "$DEST/t/re" ] && [ -f "$DEST/regen/keywords.pl" ] && [ -f "$DEST/lib/unicore/TestProp.pl" ]; then
    echo "Perl/perl5 ($TAG) t/, regen/, and lib/unicore/TestProp.pl already present at $DEST"
    exit 0
fi

if [ -d "$DEST/.git" ] && [ -d "$DEST/t/base" ]; then
    echo "Ensuring t/, regen/, and lib/unicore/ in sparse checkout at $DEST ..."
    git -C "$DEST" sparse-checkout set --no-cone '/t/**' '/regen/**' '/lib/unicore/**'
else
    echo "Fetching official Perl/perl5 ($TAG) t/, regen/, and lib/unicore/ into $DEST ..."
    rm -rf "$DEST"
    git clone --depth 1 --branch "$TAG" --filter=blob:none --sparse https://github.com/Perl/perl5.git "$DEST"
    git -C "$DEST" sparse-checkout set --no-cone '/t/**' '/regen/**' '/lib/unicore/**'
fi

if [ ! -f "$DEST/lib/unicore/TestProp.pl" ] && [ -f "$DEST/lib/unicore/mktables" ]; then
    echo "Generating $DEST/lib/unicore/TestProp.pl via mktables ..."
    (cd "$DEST/lib/unicore" && perl ./mktables -maketest -p >/dev/null)
fi
echo "Fetched $DEST/t, regen/, and lib/unicore/TestProp.pl successfully."
