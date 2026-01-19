# ============================================================================
# Script de Bloqueo de Internet para Proyecto Académico
# Escuela Politécnica Nacional - Ingeniería en Software
# ============================================================================
# Descripción: Bloquea el acceso a internet mediante reglas de firewall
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
    Write-Log "Iniciando bloqueo de internet..."
    
    # Deshabilitar adaptadores de red activos (excepto loopback/virtuales) y registrar para poder restaurar
    $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and -not $_.Virtual -and $_.HardwareInterface -and $_.ifAlias -notmatch 'Loopback' }
    if (-not $adapters) {
        Write-Log "AVISO: No se encontraron adaptadores activos para deshabilitar"
    } else {
        $adapterNames = ($adapters | Select-Object -ExpandProperty Name)
        Write-Log "Deshabilitando adaptadores activos: $($adapterNames -join ', ')"
        $adapters | ForEach-Object { Disable-NetAdapter -Name $_.Name -Confirm:$false -PassThru | Out-Null }
        $adapters | Select-Object -ExpandProperty Name | Set-Content -Path $AdaptersFile
    }

    Write-Log "ÉXITO: Internet bloqueado (adaptadores deshabilitados)"
    Write-Log "========================================="
    exit 0
    
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    Write-Log "Stack Trace: $($_.ScriptStackTrace)"
    exit 1
}
