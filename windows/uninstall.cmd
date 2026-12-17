@echo off
rem Removes the "Checksum" entry from Explorer's right-click menu. Run elevated.
REG DELETE "HKCR\*\shell\checksum" /f
REG DELETE "HKCR\Directory\shell\checksum" /f
