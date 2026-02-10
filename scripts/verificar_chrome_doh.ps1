# ============================================================================
# Script de Verificacion de DNS over HTTPS en Chrome
# ============================================================================
# Este script verifica si Chrome tiene DNS over HTTPS (DoH) activado
# y proporciona instrucciones para desactivarlo
# ============================================================================

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  VERIFICADOR DE DNS over HTTPS (DoH)  " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Verificar configuracion de Chrome
$chromePrefsPath = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Preferences"

if (Test-Path $chromePrefsPath) {
    Write-Host "[OK] Chrome instalado detectado" -ForegroundColor Green
    
    try {
        $prefs = Get-Content $chromePrefsPath -Raw | ConvertFrom-Json
        $dnsOverHttpsMode = $prefs.dns_over_https.mode
        $dnsOverHttpsTemplates = $prefs.dns_over_https.templates
        
        Write-Host ""
        Write-Host "Configuracion actual de DNS:" -ForegroundColor Yellow
        Write-Host "  Modo DoH: $dnsOverHttpsMode" -ForegroundColor White
        
        if ($dnsOverHttpsMode -eq "secure" -or $dnsOverHttpsMode -eq "automatic") {
            Write-Host ""
            Write-Host "[!] PROBLEMA DETECTADO: DNS over HTTPS ESTA ACTIVO" -ForegroundColor Red
            Write-Host ""
            Write-Host "Esto hace que Chrome IGNORE el archivo hosts del sistema." -ForegroundColor Yellow
            Write-Host "Por eso los sitios bloqueados aun cargan." -ForegroundColor Yellow
        } else {
            Write-Host ""
            Write-Host "[OK] DNS over HTTPS parece estar desactivado" -ForegroundColor Green
        }
    } catch {
        Write-Host "[WARN] No se pudo leer la configuracion de Chrome" -ForegroundColor Yellow
    }
} else {
    Write-Host "[INFO] Chrome no detectado en la ubicacion predeterminada" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  INSTRUCCIONES PARA DESACTIVAR DoH    " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "OPCION 1: Desactivar manualmente en Chrome" -ForegroundColor Yellow
Write-Host "  1. Abre Chrome y ve a: chrome://settings/security" -ForegroundColor White
Write-Host "  2. Busca la seccion 'Privacidad y seguridad'" -ForegroundColor White
Write-Host "  3. Desactiva el interruptor 'Usar DNS seguro'" -ForegroundColor White
Write-Host "  4. Reinicia Chrome completamente" -ForegroundColor White
Write-Host ""

Write-Host "OPCION 2: Usar parametro de linea de comandos" -ForegroundColor Yellow
Write-Host "  Cierra Chrome y ejecuta:" -ForegroundColor White
Write-Host '  chrome.exe --disable-features="DnsOverHttps"' -ForegroundColor Cyan
Write-Host ""

Write-Host "OPCION 3: Configurar via Registro de Windows (Permanente)" -ForegroundColor Yellow
Write-Host "  Ejecuta este comando en PowerShell como Administrador:" -ForegroundColor White
Write-Host '  Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DnsOverHttpsMode" -Value "off" -Type String' -ForegroundColor Cyan
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Despues de desactivar DoH, REINICIA Chrome" -ForegroundColor Yellow
Write-Host "y vuelve a probar el bloqueo." -ForegroundColor Yellow
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Verificar archivo hosts
Write-Host "Verificando archivo hosts..." -ForegroundColor Cyan
$hostsEntries = Get-Content "C:\Windows\System32\drivers\etc\hosts" | Select-String "^127\.0\.0\.1\s+" | Where-Object { $_ -notmatch "#" }

if ($hostsEntries) {
    Write-Host ""
    Write-Host "Dominios actualmente bloqueados:" -ForegroundColor Green
    $hostsEntries | ForEach-Object {
        Write-Host "  $($_.Line)" -ForegroundColor White
    }
} else {
    Write-Host ""
    Write-Host "[INFO] No hay dominios bloqueados en el archivo hosts" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "Presiona Enter para cerrar..." -ForegroundColor Gray
Read-Host
