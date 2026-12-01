@echo off
setlocal
cd /d "%~dp0..\.."
call build\tools\activate.cmd
if errorlevel 1 exit /b 1
set "VERSION_FILE=VERSION-DEV"
set "PYTHONPATH=%CD%\bindings\python"
set "HCPABE_NATIVE_LIBRARY=%CD%\build\artifacts\windows\libhybrid-pq-cp-abe.dll"
cl.exe /nologo /MD /GS /sdl /guard:cf /O2 /EHsc /utf-8 /std:c++17 ^
 /Iinclude /Ibuild\deps\windows\include /Ibuild\deps\windows\include\liboqs ^
 tests\cpp\signature_legacy_test.cpp /Fobuild\tmp\signature-legacy.obj /Febuild\artifacts\windows\signature-legacy-test.exe ^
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
build\artifacts\windows\signature-legacy-test.exe vendor\pqc-underskrift\tests\fixtures\sample.pdf tests\fixtures\covercrypt-legacy.json
if errorlevel 1 exit /b 1
python -X utf8 tests\test_signature_abi.py "%HCPABE_NATIVE_LIBRARY%"
if errorlevel 1 exit /b 1
python -X utf8 tests\test_pdf_signature_negative.py "%HCPABE_NATIVE_LIBRARY%"
if errorlevel 1 exit /b 1
python -X utf8 tests\test_signature_replay.py
exit /b %errorlevel%
