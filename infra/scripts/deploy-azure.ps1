<#
.SYNOPSIS
Deploys IoT Sentinel (demo or private) to Azure using Bicep with interactive cost confirmation.

.EXAMPLE
.\infra\scripts\deploy-azure.ps1 -Environment demo -Location eastus2 -BudgetEmail you@example.com
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("demo", "private")]
    [string]$Environment,

    [string]$Location = "eastus2",
    [string]$ResourceGroup = "rg-iot-sentinel-$Environment",
    [string]$AllowedSubnet = "192.168.1.0/24",
    [string]$BudgetEmail = "",
    [int]$MonthlyBudgetUsd = 10,
    [string]$EntraTenantId = "",
    [string]$EntraClientId = "",
    [string]$EntraApiScope = ""
)

$ErrorActionPreference = "Stop"

Write-Host "Checking Azure CLI login..." -ForegroundColor Cyan
$account = az account show --output json | ConvertFrom-Json
Write-Host "Active subscription: $($account.name) ($($account.id))" -ForegroundColor Green

Write-Host ""
Write-Host "This will provision Azure resources in resource group '$ResourceGroup' ($Location):" -ForegroundColor Yellow
Write-Host "  - Azure Container Registry (Basic)"
Write-Host "  - Azure Container Apps Environment (scale-to-zero Consumption)"
Write-Host "  - Azure Service Bus Basic (scan-reports and commands queues)"
Write-Host "  - Azure Database for PostgreSQL Flexible Server (Standard_B1ms)"
Write-Host "  - Azure Key Vault + User-Assigned Managed Identity"
Write-Host "  - Monthly Azure Budget alert at `$$MonthlyBudgetUsd USD"
Write-Host ""
$confirm = Read-Host "Type YES to create or update these Azure resources"
if ($confirm -ne "YES") {
    Write-Host "Deployment cancelled. No Azure resources were created."
    exit 0
}

$pgPassword = Read-Host "Enter a strong PostgreSQL admin password (stored in Key Vault)" -AsSecureString
$pgPasswordPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pgPassword)
)

# Generate strong random secrets for Key Vault
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$agentToken = [Convert]::ToHexString($bytes).ToLower()
$rng.GetBytes($bytes)
$jwtSecret = [Convert]::ToHexString($bytes).ToLower()

az group create --name $ResourceGroup --location $Location --output none

$paramFile = Join-Path $PSScriptRoot "..\bicep\params.$Environment.bicepparam"
$budgetStart = (Get-Date -Day 1).ToString("yyyy-MM-01")

Write-Host "Deploying Bicep template ($Environment)..." -ForegroundColor Cyan
$deployJson = az deployment group create `
    --resource-group $ResourceGroup `
    --parameters $paramFile `
    --parameters allowedSubnet=$AllowedSubnet `
                 postgresAdminPassword=$pgPasswordPlain `
                 agentApiToken=$agentToken `
                 jwtSecret=$jwtSecret `
                 budgetAlertEmail=$BudgetEmail `
                 monthlyBudgetUsd=$MonthlyBudgetUsd `
                 budgetStartDate=$budgetStart `
                 entraTenantId=$EntraTenantId `
                 entraClientId=$EntraClientId `
                 entraApiScope=$EntraApiScope `
    --output json

$outputs = ($deployJson | ConvertFrom-Json).properties.outputs
$acrServer = $outputs.acrLoginServer.value
$acrName = $acrServer.Split(".")[0]

Write-Host "Building and pushing container images in Azure Container Registry ($acrName)..." -ForegroundColor Cyan
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
az acr build --registry $acrName --image "iot-sentinel-platform:latest" (Join-Path $repoRoot "platform")
az acr build --registry $acrName --image "iot-sentinel-dashboard:latest" (Join-Path $repoRoot "dashboard")
if ($Environment -eq "demo") {
    az acr build --registry $acrName --image "iot-sentinel-agent:latest" (Join-Path $repoRoot "agent")
}

Write-Host ""
Write-Host "Deployment finished!" -ForegroundColor Green
Write-Host "  Dashboard URL:       $($outputs.dashboardUrl.value)"
Write-Host "  Service Bus:         $($outputs.serviceBusNamespace.value)"
Write-Host "  Key Vault:           $($outputs.keyVaultUri.value)"
Write-Host "  PostgreSQL server:   $($outputs.postgresServerFqdn.value)"
Write-Host ""
Write-Host "Cost tip: stop PostgreSQL when not actively demoing:" -ForegroundColor Yellow
Write-Host "  az postgres flexible-server stop --resource-group $ResourceGroup --name $($outputs.postgresServerFqdn.value.Split('.')[0])"
