# ============================================================================
# Script de Desbloqueo de Sitios Web mediante Archivo HOSTS
# Escuela Politecnica Nacional - Ingenieria en Software
# ============================================================================
# Descripcion: Desbloquea el acceso a un sitio eliminando entrada del archivo hosts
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
    Write-Log "Iniciando desbloqueo de sitio web..."
    Write-Log "URL recibida: $url"
    
    # Extraer el host completo (FQDN)
    $hostname = Extract-Host -Url $url
    Write-Log "Host extraido: $hostname"
    
    # Preparar TODAS las variantes del dominio a desbloquear
    $hostsToUnblock = @($hostname)
    
    # Si NO empieza con www., agregar tambien la version con www.
    if (-not $hostname.StartsWith("www.")) {
        $hostsToUnblock += "www.$hostname"
    } else {
        # Si empieza con www., agregar tambien sin www.
        $hostsToUnblock += $hostname.Substring(4)
    }
    
    Write-Log "Dominios a desbloquear: $($hostsToUnblock -join ', ')"
    
    # PASO 1: Modificacion del archivo hosts
    Write-Host "\n[PASO 1/2] Modificando archivo hosts..." -ForegroundColor Cyan
    try {
        Cleanup-OldBackups -FilePath $HostsFile -KeepCount 5
        
        $backupFile = "$HostsFile.backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
        Copy-Item -Path $HostsFile -Destination $backupFile -ErrorAction SilentlyContinue
        Write-Log "Backup creado: $backupFile"
        
        $hostsContent = Get-Content -Path $HostsFile -ErrorAction Stop
        Write-Host "`n[DEBUG] Archivo hosts leido - Total de lineas: $($hostsContent.Count)" -ForegroundColor Magenta
        
        # Crear lista para almacenar las lineas que se mantendran
        $linesToKeep = @()
        $linesRemoved = 0
        
        # Iterar sobre cada linea y decidir si mantenerla
        foreach ($line in $hostsContent) {
            $shouldRemove = $false
            
            # Verificar si la linea coincide con alguna de las variantes a desbloquear
            foreach ($hostToUnblock in $hostsToUnblock) {
                if ($line -match "^127\.0\.0\.1\s+$([regex]::Escape($hostToUnblock))\s*$") {
                    $shouldRemove = $true
                    $linesRemoved++
                    Write-Host "  [X] Eliminando: $line" -ForegroundColor Red
                    Write-Log "Linea eliminada: $line"
                    break
                }
            }
            
            # Si no se debe eliminar, mantener la linea
            if (-not $shouldRemove) {
                $linesToKeep += $line
            }
        }
        
        if ($linesRemoved -eq 0) {
            Write-Log "AVISO: Ningun dominio estaba bloqueado en el archivo hosts"
            Remove-Item -Path $backupFile -ErrorAction SilentlyContinue
        } else {
            # Sobrescribir el archivo hosts con el contenido filtrado
            $linesToKeep | Out-File -FilePath $HostsFile -Encoding ASCII -Force -ErrorAction Stop
            Write-Log "EXITO: $linesRemoved linea(s) eliminada(s) del archivo hosts"
            Write-Log "Lineas preservadas: $($linesToKeep.Count)"
            
            # Verificar que las lineas se eliminaron correctamente
            Write-Host "`n[VERIFICACION] Leyendo archivo hosts actualizado..." -ForegroundColor Cyan
            $hostsContentUpdated = Get-Content -Path $HostsFile
            foreach ($hostToUnblock in $hostsToUnblock) {
                $found = $hostsContentUpdated | Where-Object { $_ -match "^127\.0\.0\.1\s+$([regex]::Escape($hostToUnblock))" }
                if ($found) {
                    Write-Host "  [WARN] ADVERTENCIA: Aun existe: $hostToUnblock" -ForegroundColor Yellow
                } else {
                    Write-Host "  [OK] Confirmado eliminado: $hostToUnblock" -ForegroundColor Green
                }
            }
        }
        
    } catch [System.UnauthorizedAccessException] {
        Write-Log "ERROR: Acceso denegado al archivo hosts. Puede estar protegido por antivirus."
        throw "No se pudo modificar el archivo hosts. Verifique permisos o exclusiones de antivirus."
    } catch {
        Write-Log "ERROR al modificar archivo hosts: $($_.Exception.Message)"
        throw
    }
    
    # PASO 2: Limpieza agresiva de cache DNS
    Write-Host "\n[PASO 2/2] Limpiando cache DNS..." -ForegroundColor Cyan
    Write-Log "Limpiando cache DNS..."
    try {
        $flushResult = ipconfig /flushdns 2>&1
        Write-Log "Cache DNS limpiado exitosamente"
        Write-Host "  [OK] Cache DNS limpiado" -ForegroundColor Green
    } catch {
        Write-Log "AVISO: No se pudo limpiar el cache DNS: $($_.Exception.Message)"
    }
    
    # Reiniciar servicio DNS Client
    try {
        Restart-Service -Name "Dnscache" -Force -ErrorAction Stop
        Write-Log "Servicio DNS Client reiniciado"
        Write-Host "  [OK] Servicio DNS reiniciado" -ForegroundColor Green
    } catch {
        Write-Log "AVISO: No se pudo reiniciar DNS Client: $($_.Exception.Message)"
    }
    
    Write-Log "EXITO: Sitio(s) desbloqueado(s) correctamente"
    Write-Log "========================================="
    Write-Host "" -ForegroundColor Green
    Write-Host "================================================" -ForegroundColor Green
    Write-Host "  [OK] DESBLOQUEO COMPLETADO EXITOSAMENTE     " -ForegroundColor Green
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
