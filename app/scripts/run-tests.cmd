@echo off
rem Runs all 14 JUnit tests on Windows. Extra arguments go to Maven, for example:
rem   scripts\run-tests.cmd -Dtest=ConfTrackFlowTest#T8_lockoutAfterThreshold
cd /d "%~dp0.."
for /f "tokens=2,*" %%a in ('reg query HKCU\Environment /v CONFTRACK_PSQL 2^>nul ^| find "CONFTRACK_PSQL"') do set "CONFTRACK_PSQL=%%b"
for /f "tokens=2,*" %%a in ('reg query HKCU\Environment /v CONFTRACK_PGPORT 2^>nul ^| find "CONFTRACK_PGPORT"') do set "PGPORT=%%b"
if "%CONFTRACK_PSQL%"=="" for /d %%d in ("C:\Program Files\PostgreSQL\*") do if exist "%%d\bin\psql.exe" set "CONFTRACK_PSQL=%%d\bin\psql.exe"
call mvn test %*
pause
