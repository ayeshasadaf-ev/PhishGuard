@echo off
REM Compile and run PhishGuard (Windows). Requires JDK 21+ on PATH.
if not exist out mkdir out
javac --release 21 -d out src\*.java
if errorlevel 1 (echo Compile failed & pause & exit /b 1)

REM Secrets live in a private env.bat that is NOT committed.
REM Copy env.bat.example to env.bat and fill it in. Without it the app runs with file storage and no Safe Browsing.
if exist env.bat call env.bat

java -cp "out;lib\*" Main
pause
