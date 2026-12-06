@echo off
REM ============================================================
REM  Cyber Threat Detection - one-click start (Windows)
REM  Requires Java 17 or newer. Maven is downloaded automatically.
REM ============================================================
cd /d "%~dp0"
echo Starting Cyber Threat Detection on http://localhost:8080 ...
echo Login: admin / admin123
call "%~dp0mvnw.cmd" spring-boot:run
pause
