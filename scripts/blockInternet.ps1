# ============================================================================
# Script de Bloqueo de Sitios Web mediante Archivo HOSTS
# Escuela Politecnica Nacional - Ingenieria en Software
# ============================================================================
# Descripcion: Bloquea el acceso a un sitio especifico mediante archivo hosts
# ============================================================================

param(
    [Parameter(Mandatory=$true)]
    [string]$url
)

# Configuracion
$ErrorActionPreference = "Stop"
$HostsFile = "C:\Windows\System32\drivers\etc\hosts"
$LogFile = Join-Path $PSScriptRoot "firewall_actions.log"

function Write-Log {
    param([string]$Message)
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "[$Timestamp] $Message"
    try {
        Add-Content -Path $LogFile -Value $LogMessage -ErrorAction SilentlyContinue
    } catch {}
    Write-Host $LogMessage
}

function Cleanup-OldBackups {
    param([string]$FilePath, [int]$KeepCount = 5)
    
    try {
        $backups = Get-ChildItem -Path "$FilePath.backup_*" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
        
        if ($backups.Count -gt $KeepCount) {
            $backups | Select-Object -Skip $KeepCount | ForEach-Object {
                Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
                Write-Log "Backup antiguo eliminado: $($_.Name)"
            }
        }
    } catch {
        Write-Log "AVISO: No se pudieron limpiar backups antiguos: $($_.Exception.Message)"
    }
}

# Verificacion de permisos de administrador
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "ERROR CRITICO: Este script requiere permisos de Administrador" -ForegroundColor Red
    Write-Host "Por favor, ejecute PowerShell como Administrador y vuelva a intentar." -ForegroundColor Yellow
    Write-Log "ERROR: Script ejecutado sin permisos de administrador"
    exit 1
}

# Funcion para reiniciar el servicio DNS Client
function Restart-DNSClientService {
    Write-Log "Reiniciando servicio DNS Client..."
    try {
        Restart-Service -Name "Dnscache" -Force -ErrorAction Stop
        Write-Log "Servicio DNS Client reiniciado exitosamente"
        Write-Host "  [OK] Servicio DNS reiniciado" -ForegroundColor Green
    } catch {
        Write-Log "AVISO: No se pudo reiniciar DNS Client: $($_.Exception.Message)"
        Write-Host "  [WARN] No se pudo reiniciar DNS Client" -ForegroundColor Yellow
    }
}

# Funcion para extraer el host (FQDN)
function Extract-Host {
    param([string]$Url)
    
    try {
        $uri = New-Object System.Uri($Url)
        return $uri.Host
    } catch {
        Write-Log "ERROR: URL invalida proporcionada: $Url"
        throw "La URL proporcionada no es valida. Formato esperado: https://dominio.com/path"
    }
}

try {
    Write-Log "========================================="
    Write-Log "Iniciando bloqueo de sitio web..."
    Write-Log "URL recibida: $url"
    
    # Extraer el host completo (FQDN)
    $hostname = Extract-Host -Url $url
    Write-Log "Host extraido: $hostname"
    
    # Preparar TODAS las variantes del dominio a bloquear
    $hostsToBlock = @($hostname)
    
    # Si NO empieza con www., agregar tambien la version con www.
    if (-not $hostname.StartsWith("www.")) {
        $hostsToBlock += "www.$hostname"
    } else {
        # Si empieza con www., agregar tambien sin www.
        $hostsToBlock += $hostname.Substring(4)
    }
    
    Write-Log "Dominios a bloquear: $($hostsToBlock -join ', ')"
    
    # PASO 1: Modificacion del archivo hosts
    Write-Host "\n[PASO 1/3] Modificando archivo hosts..." -ForegroundColor Cyan
    try {
        Cleanup-OldBackups -FilePath $HostsFile -KeepCount 5
        
        $backupFile = "$HostsFile.backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
        Copy-Item -Path $HostsFile -Destination $backupFile -ErrorAction SilentlyContinue
        Write-Log "Backup creado: $backupFile"
        
        $hostsContent = Get-Content -Path $HostsFile -ErrorAction Stop
        Write-Host "`n[DEBUG] Archivo hosts leido - Total de lineas: $($hostsContent.Count)" -ForegroundColor Magenta
        
        # Recolectar todas las lineas que necesitan agregarse
        $linesToAdd = @()
        $linesAdded = 0
        
        foreach ($hostToBlock in $hostsToBlock) {
            $lineExists = $false
            foreach ($line in $hostsContent) {
                if ($line -match "^127\.0\.0\.1\s+$([regex]::Escape($hostToBlock))\s*$") {
                    $lineExists = $true
                    break
                }
            }
            
            if ($lineExists) {
                Write-Host "  [SKIP] '$hostToBlock' ya bloqueado" -ForegroundColor Yellow
            } else {
                $blockLine = "127.0.0.1 $hostToBlock"
                $linesToAdd += $blockLine
                Write-Host "  [+] Preparado: $blockLine" -ForegroundColor Cyan
                Write-Log "Linea preparada: $blockLine"
                $linesAdded++
            }
        }
        
        # Escribir TODAS las lineas de una sola vez para evitar bloqueos
        if ($linesToAdd.Count -gt 0) {
            try {
                # Agregar todas las lineas en una sola operacion
                $linesToAdd | Add-Content -Path $HostsFile -Encoding ASCII -ErrorAction Stop
                Write-Host "`n  [OK] $($linesToAdd.Count) linea(s) escritas exitosamente" -ForegroundColor Green
                Write-Log "EXITO: $linesAdded linea(s) anadida(s) al archivo hosts"
            } catch {
                Write-Log "ERROR: No se pudieron escribir las lineas: $($_.Exception.Message)"
                throw "Fallo al escribir en el archivo hosts: $($_.Exception.Message)"
            }
        } else {
            Write-Log "AVISO: Todos los dominios ya estaban bloqueados"
            Remove-Item -Path $backupFile -ErrorAction SilentlyContinue
        }
        
        # Verificar que las lineas se escribieron correctamente
        Write-Host "`n[VERIFICACION] Leyendo archivo hosts actualizado..." -ForegroundColor Cyan
        $hostsContentUpdated = Get-Content -Path $HostsFile
        foreach ($hostToBlock in $hostsToBlock) {
            $found = $hostsContentUpdated | Where-Object { $_ -match "^127\.0\.0\.1\s+$([regex]::Escape($hostToBlock))" }
            if ($found) {
                Write-Host "  [OK] Confirmado en archivo: $hostToBlock" -ForegroundColor Green
            } else {
                Write-Host "  [ERROR] NO ENCONTRADO: $hostToBlock" -ForegroundColor Red
            }
        }
        
    } catch [System.UnauthorizedAccessException] {
        Write-Log "ERROR: Acceso denegado al archivo hosts. Puede estar protegido por antivirus."
        throw "No se pudo modificar el archivo hosts. Verifique permisos o exclusiones de antivirus."
    } catch {
        Write-Log "ERROR al modificar archivo hosts: $($_.Exception.Message)"
        throw
    }
    
    # Conteo regresivo de 5 segundos
    Write-Host "" -ForegroundColor Yellow
    Write-Host "================================================" -ForegroundColor Yellow
    Write-Host " SITIO BLOQUEADO - CERRANDO PESTANA...        " -ForegroundColor Yellow
    Write-Host "================================================" -ForegroundColor Yellow
    
    for ($i = 5; $i -gt 0; $i--) {
        Write-Host "  [*] Cerrando en $i segundos..." -ForegroundColor Cyan
        Start-Sleep -Seconds 1
    }
    Write-Host "  [OK] Tiempo agotado - La extension cerrara la pestana" -ForegroundColor Red
    
    # Notificacion de bloqueo
    Write-Host "`nBloqueo aplicado. La pestana sera cerrada por la extension." -ForegroundColor Yellow
    
    # PASO 2: Limpieza agresiva de cache DNS
    Write-Host "\n[PASO 2/3] Limpiando cache DNS..." -ForegroundColor Cyan
    Write-Log "Limpiando cache DNS..."
    try {
        $flushResult = ipconfig /flushdns 2>&1
        Write-Log "Cache DNS limpiado exitosamente"
        Write-Host "  [OK] Cache DNS limpiado" -ForegroundColor Green
    } catch {
        Write-Log "AVISO: No se pudo limpiar el cache DNS: $($_.Exception.Message)"
    }
    
    # Reiniciar servicio DNS Client para forzar recarga
    Restart-DNSClientService
    
    # PASO 3: Advertencia sobre DNS over HTTPS
    Write-Host "\n[PASO 3/3] Verificando configuracion del navegador..." -ForegroundColor Cyan
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Red
    Write-Host "  [!!!] SI EL SITIO AUN CARGA, ES POR DNS over HTTPS (DoH)" -ForegroundColor Red
    Write-Host "============================================================" -ForegroundColor Red
    Write-Host ""
    Write-Host "Chrome usa DoH por defecto, lo que IGNORA el archivo hosts." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "SOLUCION RAPIDA:" -ForegroundColor Green
    Write-Host "  1. Abre Chrome -> chrome://settings/security" -ForegroundColor White
    Write-Host "  2. Desactiva 'Usar DNS seguro' (Use secure DNS)" -ForegroundColor White
    Write-Host "  3. REINICIA Chrome completamente" -ForegroundColor White
    Write-Host "  4. Vuelve a intentar acceder al sitio" -ForegroundColor White
    Write-Host ""
    Write-Host "O ejecuta el verificador:" -ForegroundColor Cyan
    Write-Host "  .\scripts\verificar_chrome_doh.ps1" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Red
    
    Write-Log "EXITO: Sitio(s) bloqueado(s) correctamente"
    Write-Log "========================================="
    Write-Host "" -ForegroundColor Green
    Write-Host "================================================" -ForegroundColor Green
    Write-Host "   [OK] BLOQUEO COMPLETADO EXITOSAMENTE       " -ForegroundColor Green
    Write-Host "================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "La ventana se mantendra abierta. Cierrala manualmente cuando termines." -ForegroundColor Yellow
    Write-Host "O presiona Enter para cerrar..." -ForegroundColor Cyan
    Read-Host
    exit 0
    
} catch {
    Write-Log "ERROR FATAL: $($_.Exception.Message)"
    Write-Log "Stack Trace: $($_.ScriptStackTrace)"
    Write-Host "`nERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Presiona Enter para cerrar..." -ForegroundColor Yellow
    Read-Host
    exit 1
}
