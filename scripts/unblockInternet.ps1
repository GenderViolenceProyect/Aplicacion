# ============================================================================
# Script de Desbloqueo de Internet para Proyecto Académico
# Escuela Politécnica Nacional - Ingeniería en Software
# ============================================================================
# Descripción: Restaura el acceso a internet removiendo reglas de firewall
# Uso: Ejecutar como administrador
# ============================================================================

# Configuración
$ErrorActionPreference = "Stop"
$LogFile = Join-Path $PSScriptRoot "firewall_actions.log"
$RuleName = "EPN_ContentFilter_BlockAll"
$AdaptersFile = Join-Path $PSScriptRoot "disabled_adapters.txt"

function Write-Log {
    param([string]$Message)
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogMessage = "[$Timestamp] $Message"
    Add-Content -Path $LogFile -Value $LogMessage
    Write-Host $LogMessage
}

# Verificar permisos de administrador
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Log "ERROR: Este script requiere permisos de administrador"
    exit 1
}

try {
    Write-Log "========================================="
    Write-Log "Iniciando desbloqueo de internet..."
    
    # Rehabilitar adaptadores previamente deshabilitados
    if (Test-Path $AdaptersFile) {
        $adapters = Get-Content $AdaptersFile | Where-Object { $_ -and (Get-NetAdapter -Name $_ -ErrorAction SilentlyContinue) }
        if ($adapters) {
            Write-Log "Habilitando adaptadores: $($adapters -join ', ')"
            $adapters | ForEach-Object { Enable-NetAdapter -Name $_ -Confirm:$false -PassThru | Out-Null }
        } else {
            Write-Log "No se encontraron adaptadores para habilitar en el registro"
        }
        Remove-Item $AdaptersFile -ErrorAction SilentlyContinue
    } else {
        Write-Log "No hay registro de adaptadores deshabilitados"
    }

    Write-Log "ÉXITO: Internet desbloqueado (adaptadores habilitados)"
    Write-Log "========================================="
    exit 0
    
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    Write-Log "Stack Trace: $($_.ScriptStackTrace)"
    exit 1
}
