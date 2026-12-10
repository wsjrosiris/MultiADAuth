@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

if not exist "%~dp0bin\x64\Release" mkdir "%~dp0bin\x64\Release"
pushd "%~dp0"

rc.exe /nologo /fo "bin\x64\Release\resource.res" MultiAdAuth.CredentialProvider.rc
if errorlevel 1 exit /b 1

cl.exe /nologo /std:c++17 /utf-8 /W4 /EHsc /O2 /MT /DUNICODE /D_UNICODE /LD ^
  DllMain.cpp MultiAdProvider.cpp MultiAdCredential.cpp ServiceIpcClient.cpp ^
  /Fe:"bin\x64\Release\MultiAdAuth.CredentialProvider.dll" ^
  /Fo:"bin\x64\Release\\" ^
  /link /DEF:MultiAdAuth.CredentialProvider.def ^
  "bin\x64\Release\resource.res" ^
  secur32.lib credui.lib advapi32.lib user32.lib gdi32.lib ole32.lib uuid.lib shlwapi.lib

set RC=%ERRORLEVEL%
popd
exit /b %RC%
