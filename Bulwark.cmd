@echo off
rem Starts the Bulwark console elevated. Double-click on the domain controller.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-ExecutionPolicy','Bypass','-File','\"%~dp0Start-Bulwark.ps1\"'"
