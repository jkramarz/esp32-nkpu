@echo off
REM ===========================================================================
REM  Client setup WITHOUT a domain. Run elevated.
REM  Usage: setup.cmd BitLocker-NetworkUnlock.cer
REM
REM  Translated from the German original in Alice Haap's JNKPU-standalone fork
REM  (1.2.0), which comes from the JNKPU project.
REM ===========================================================================
setlocal
if "%~1"=="" ( echo Usage: setup.cmd ^<BitLocker-NetworkUnlock.cer^> & exit /b 1 )
if not exist "%~1" ( echo File not found: %~1 & exit /b 1 )

echo.
echo === FIRST: Recovery key available offline? ===
echo     From here on, HKLM\SOFTWARE\Policies\Microsoft\FVE is modified.
echo     Abort with Ctrl-C, continue with Enter.
pause >nul

echo.
echo === Certificate into the FVE_NKP policy store ===
REM This is the trick: -grouppolicy writes into the store bootmgr reads -
REM without a domain, without GPMC. The store is a serialized CryptoAPI
REM store, not raw DER - that is why certutil has to build it.
certutil -f -grouppolicy -addstore FVE_NKP "%~1"
if errorlevel 1 ( echo ERROR during addstore & exit /b 1 )

echo.
echo === Policy values ===
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v OSManageNKP        /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UseAdvancedStartup /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UsePIN             /t REG_DWORD /d 2 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UseTPMPIN          /t REG_DWORD /d 2 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UseTPM             /t REG_DWORD /d 2 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UseTPMKey          /t REG_DWORD /d 2 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v UseTPMKeyPIN       /t REG_DWORD /d 2 /f
REM 0=disallow 1=require 2=allow. Use UsePIN=1 if you want to enforce TPM+PIN.

echo.
echo === Check ===
reg query "HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\FVE_NKP\Certificates" 2>nul
if errorlevel 1 ( echo   WARNING: FVE_NKP\Certificates is empty - addstore did not take. )

echo.
echo === REBOOT NOW ===
echo     The protector only appears after a reboot with the active policy
echo     and a valid certificate in the store.
echo.
echo     Then check:  manage-bde.exe -protectors -get C:
echo     Looking for: "Network (Certificate Based)"   or TpmCertificate (9)
endlocal