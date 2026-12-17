"""Adds "Checksum" to the right-click menu of Files (Nautilus) for files and
folders: the Linux counterpart of the Explorer entry on Windows.

It starts checksum-tool with the whole selection in one process (Explorer
starts one process per file; Nautilus hands over the selection at once).
Needs nautilus-python (`sudo dnf install nautilus-python`), and is loaded
from ~/.local/share/nautilus-python/extensions/ (or the system-wide
/usr/share/nautilus-python/extensions/) when Files starts.
"""

import os

from gi.repository import Gio, GLib, GObject, Nautilus

# install.sh puts the installed binary's path here. Left as is (running from
# a checkout), checksum-tool is looked up on PATH.
CHECKSUM_TOOL = "@CHECKSUM_TOOL@"


def _program():
    if not CHECKSUM_TOOL.startswith("@"):
        return CHECKSUM_TOOL if os.access(CHECKSUM_TOOL, os.X_OK) else None
    return GLib.find_program_in_path("checksum-tool")


class ChecksumMenu(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files):
        # Only local files (gvfs mounts count: they have a FUSE path), and
        # only while checksum-tool is installed.
        paths = [f.get_location().get_path() for f in files]
        if not paths or None in paths or _program() is None:
            return []
        item = Nautilus.MenuItem(
            name="ChecksumTool::Checksum",
            label="Checksum",
            tip="Show the MD5, SHA-1, SHA-256 and SHA-512 of the selection",
        )
        item.connect("activate", self._open, paths)
        return [item]

    def _open(self, _item, paths):
        program = _program()
        if program is None:
            return
        # "--": a path starting with "-" is a path, not an option. GSubprocess
        # reaps the process when it exits, so none is left behind as a zombie.
        try:
            Gio.Subprocess.new([program, "--", *paths], Gio.SubprocessFlags.NONE)
        except GLib.Error as e:
            print(f"checksum_tool: couldn't start {program}: {e.message}")
