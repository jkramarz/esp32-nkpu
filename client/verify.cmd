@echo off
REM Translated from the German original in Alice Haap's JNKPU-standalone fork
REM (1.2.0), which comes from the JNKPU project.
echo === Protector present? ===
manage-bde.exe -protectors -get C: | findstr /i "Network Certificate TpmCertificate"
echo.
echo === OSManageNKP ===
reg query "HKLM\SOFTWARE\Policies\Microsoft\FVE" /v OSManageNKP
echo.
echo === Certificate in the FVE_NKP store ===
reg query "HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\FVE_NKP\Certificates"
echo.
echo The entry name must equal the certificate's thumbprint.