#!/bin/sh
# Removes what install.sh installed (same PREFIX, ~/.local by default).
set -eu

PREFIX=${PREFIX:-$HOME/.local}
app_id=io.github.checksumtool.ChecksumTool
share="$PREFIX/share"

rm -f "$PREFIX/bin/checksum-tool" \
    "$share/nautilus-python/extensions/checksum_tool.py" \
    "$share/applications/$app_id.desktop" \
    "$share/icons/hicolor/128x128/apps/$app_id.png"
echo "Removed checksum-tool. Restart Files to drop the menu entry: nautilus -q"
