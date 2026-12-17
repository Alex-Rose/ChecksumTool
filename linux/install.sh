#!/bin/sh
# Installs checksum-tool and adds "Checksum" to the right-click menu of Files
# (Nautilus), for the current user (~/.local) by default.
#
#   linux/install.sh                      build, then install to ~/.local
#   PREFIX=/usr/local linux/install.sh    install elsewhere (run as a user
#                                         who can write there)
#   linux/install.sh --no-build           install the existing release build
#                                         (e.g. under sudo, after building
#                                         as yourself)
#
# The menu entry needs nautilus-python: sudo dnf install nautilus-python
# Files loads extensions when it starts: run `nautilus -q` afterwards.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
PREFIX=${PREFIX:-$HOME/.local}
app_id=io.github.checksumtool.ChecksumTool
bin="$PREFIX/bin/checksum-tool"
share="$PREFIX/share"

if [ "${1:-}" != "--no-build" ]; then
    (cd "$root" && cargo build --release -p checksum_tool_linux)
fi
built="$root/target/release/checksum-tool"
if [ ! -x "$built" ]; then
    echo "$built not found: build it with cargo build --release -p checksum_tool_linux" >&2
    exit 1
fi

# Writes $1 to $2 with @CHECKSUM_TOOL@ replaced by the installed binary.
substitute() {
    mkdir -p "$(dirname "$2")"
    sed "s|@CHECKSUM_TOOL@|$bin|g" "$1" > "$2.tmp"
    chmod 644 "$2.tmp"
    mv "$2.tmp" "$2"
}

install -Dm755 "$built" "$bin"
substitute "$here/nautilus/checksum_tool.py" "$share/nautilus-python/extensions/checksum_tool.py"
substitute "$here/data/$app_id.desktop.in" "$share/applications/$app_id.desktop"
install -Dm644 "$here/data/$app_id.png" "$share/icons/hicolor/128x128/apps/$app_id.png"

echo "Installed $bin"
if ! ls /usr/lib*/nautilus/extensions-4/libnautilus-python.so >/dev/null 2>&1; then
    echo "The menu entry needs nautilus-python: sudo dnf install nautilus-python"
fi
echo "Restart Files to load the menu entry: nautilus -q"
