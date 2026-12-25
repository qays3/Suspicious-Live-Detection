@echo off
setlocal
cd /d "%~dp0"
set "LOG=%~dp0build-win.log"
if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

echo suspicious detection windows build > "%LOG%"
echo started %DATE% %TIME% >> "%LOG%"
echo. >> "%LOG%"
where cargo >> "%LOG%" 2>&1
cargo --version >> "%LOG%" 2>&1
echo. >> "%LOG%"

echo building suspicious detection >> "%LOG%"
cargo build --release -p sdetect >> "%LOG%" 2>&1
if errorlevel 1 goto failed

if not exist "bin\win" mkdir "bin\win"
copy /y "target\release\sdetect.exe" "bin\win\" >> "%LOG%" 2>&1

echo. >> "%LOG%"
dir "bin\win" >> "%LOG%" 2>&1
echo. >> "%LOG%"
echo RESULT=OK >> "%LOG%"
echo finished %DATE% %TIME% >> "%LOG%"
goto end

:failed
echo. >> "%LOG%"
echo RESULT=FAILED >> "%LOG%"
echo finished %DATE% %TIME% >> "%LOG%"

:end
endlocal
