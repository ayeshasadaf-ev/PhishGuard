./run.bat@echo off
REM Compile and run the Safe Browsing tests (fake Google reply, no key needed). Requires JDK 17+ on PATH.
if not exist out mkdir out
if not exist test-out mkdir test-out
javac -d out src\*.java
if errorlevel 1 (echo Compile failed & pause & exit /b 1)
javac -cp out -d test-out test\SafeBrowsingTest.java
if errorlevel 1 (echo Test compile failed & pause & exit /b 1)
java -cp "out;test-out" SafeBrowsingTest
pause
