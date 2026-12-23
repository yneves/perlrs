#!/usr/bin/env bash
set -euo pipefail

DEST="${1:-.perl5-tests}"
TAG="v5.34.1"

if [ -d "$DEST/t/base" ] && [ -d "$DEST/t/cmd" ] && [ -d "$DEST/t/re" ]; then
    echo "Perl/perl5 ($TAG) t/ already present at $DEST/t"
    exit 0
fi

echo "Fetching official Perl/perl5 ($TAG) t/ test suite into $DEST ..."
rm -rf "$DEST"
git clone --depth 1 --branch "$TAG" --filter=blob:none --sparse https://github.com/Perl/perl5.git "$DEST"
git -C "$DEST" sparse-checkout set t
echo "Fetched $DEST/t successfully."
