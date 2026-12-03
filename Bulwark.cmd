@echo off
rem Starts the Bulwark console elevated. Double-click on the domain controller.
rem The console window starts minimized on the taskbar: it must stay open (closing it stops the console).
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -WindowStyle Minimized -ArgumentList '-NoExit','-NoProfile','-ExecutionPolicy','Bypass','-File','\"%~dp0Start-Bulwark.ps1\"'"
