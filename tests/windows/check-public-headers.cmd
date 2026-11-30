@echo off
cd /d "%~dp0..\.."
call "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 >nul
if errorlevel 1 exit /b 1
for %%H in (api.h crypto-params.h ml-dsa.h ml-kem.h aes-gcm.h composite-signature.h user-profile.h pdf-signature.h document-signature.h cpabe-scheme.h hybrid-pq-cp-abe.h) do (
  for %%D in (/DHEADER_CHECK_STATIC /DBUILD_DLL /DUSE_DLL) do (
    cl.exe /nologo /MD /W4 /WX /Zs /TC /Iinclude /DHEADER_FILE=\"hybrid_pq_cp_abe/%%H\" %%D tests\cpp\header_checks\public_headers.c
    if errorlevel 1 exit /b 1
    cl.exe /nologo /MD /EHsc /W4 /WX /Zs /TP /Iinclude /DHEADER_FILE=\"hybrid_pq_cp_abe/%%H\" %%D tests\cpp\header_checks\public_headers.cpp
    if errorlevel 1 exit /b 1
  )
)
echo PASS: All public API headers compile as C and C++ with static, DLL export and DLL import defines.
