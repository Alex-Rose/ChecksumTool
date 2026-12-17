@echo off
rem Adds "Checksum" to Explorer's right-click menu for files and folders, pointing at
rem ChecksumTool.exe in this folder. Run from an elevated prompt.
rem "%%1" is quoted so paths with spaces arrive as one argument.
REG ADD "HKCR\*\shell\checksum" /ve /d "Checksum" /f
REG ADD "HKCR\*\shell\checksum\command" /ve /d "\"%~dp0ChecksumTool.exe\" \"%%1\"" /f
REG ADD "HKCR\Directory\shell\checksum" /ve /d "Checksum" /f
REG ADD "HKCR\Directory\shell\checksum\command" /ve /d "\"%~dp0ChecksumTool.exe\" \"%%1\"" /f
