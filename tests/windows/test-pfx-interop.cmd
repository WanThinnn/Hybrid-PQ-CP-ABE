@echo off
setlocal
cd /d "%~dp0..\.."
call build\tools\activate.cmd
if errorlevel 1 exit /b 1
if not exist build\tmp\pfx-interop mkdir build\tmp\pfx-interop
set "PATH=%CD%\build\deps\windows\lib\circl;%PATH%"
cl.exe /nologo /MD /O2 /EHsc /utf-8 /std:c++17 ^
 /Iinclude /Ibuild\deps\windows\include /Ibuild\deps\windows\include\liboqs /Ibuild\deps\windows\include\circl ^
 tests\cpp\pfx_interop_test.cpp src\security\keys\composite-sign.cpp ^
 src\security\pki\der-internal.cpp src\security\pki\pfx-mac-internal.cpp src\security\pki\key-formats.cpp ^
 /Fobuild\tmp\pfx-interop\ /Febuild\tmp\pfx-interop\pfx-test.exe ^
 build\deps\windows\lib\cryptopp\libcryptopp.lib ^
 build\deps\windows\lib\liboqs\liboqs.lib ^
 build\deps\windows\lib\pqc-underskrift\libpqc_underskrift_ffi.lib ^
 build\deps\windows\lib\circl\libcircl_ffi.lib ^
 bcrypt.lib advapi32.lib ntdll.lib userenv.lib ws2_32.lib ^
 /link /ignore:4099 /MACHINE:X64
if errorlevel 1 exit /b 1
python -X utf8 tests\test_pfx_openssl_interop.py build\tmp\pfx-interop\pfx-test.exe
exit /b %errorlevel%
