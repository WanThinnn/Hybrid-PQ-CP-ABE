@echo off
setlocal
cd /d "%~dp0..\.."
rem Compatibility entry point. The cross-platform Make target runs prebuilt tests.
make test-pfx-interop
exit /b %errorlevel%
