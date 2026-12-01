@echo off
setlocal
cd /d "%~dp0..\.."
if not exist "build\tools\activate.cmd" (
  echo Missing build\tools\activate.cmd. Run configure --install from PowerShell first.
  exit /b 1
)
call "build\tools\activate.cmd"
if errorlevel 1 exit /b 1

cl.exe /nologo /MD /GS /sdl /guard:cf /O2 /Z7 /EHsc /utf-8 /std:c++17 ^
  /Iinclude /Ibuild\deps\windows\include /Ibuild\deps\windows\include\liboqs /Ibindings\ffi\circl\include ^
  src\main.cpp src\cli\abe-commands.cpp src\cli\buffer-commands.cpp src\cli\command-help.cpp ^
  src\cli\command-parser.cpp src\cli\signature-commands.cpp src\cli\key-format-commands.cpp ^
  /Febuild\artifacts\windows\pq-cp-abe.exe ^
  build\artifacts\windows\libhybrid-pq-cp-abe.lib ^
  build\deps\windows\lib\cryptopp\libcryptopp.lib ^
  build\deps\windows\lib\liboqs\liboqs.lib ^
  build\deps\windows\lib\rabe\librabe_ffi.lib ^
  build\deps\windows\lib\covercrypt\libcovercrypt_ffi.lib ^
  build\deps\windows\lib\pqc-underskrift\libpqc_underskrift_ffi.lib ^
  build\deps\windows\lib\circl\libcircl_ffi.lib ^
  bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib ^
  /link /ignore:4099 /MACHINE:X64 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF
if errorlevel 1 exit /b 1

python -X utf8 tests\test_signature_cli_native.py build\artifacts\windows\pq-cp-abe.exe
exit /b %errorlevel%
