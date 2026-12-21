<#
.SYNOPSIS
Deploys IoT Sentinel (demo or private) to Azure using Bicep with interactive cost confirmation.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\infra\scripts\deploy-azure.ps1 -Environment demo -Location eastus2 -BudgetEmail you@example.com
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

# Generate strong random secrets for Key Vault (compatible with Windows PowerShell 5.1 and 7+)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$agentToken = [BitConverter]::ToString($bytes).Replace("-", "").ToLower()
$rng.GetBytes($bytes)
$jwtSecret = [BitConverter]::ToString($bytes).Replace("-", "").ToLower()

$authMode = if ($Environment -eq "private" -and $EntraTenantId -ne "") { "entra" } else { "local" }

az group create --name $ResourceGroup --location $Location --output none

$templateFile = Join-Path $PSScriptRoot "..\bicep\main.bicep"
$budgetStart = (Get-Date -Day 1).ToString("yyyy-MM-01")

Write-Host "Step 1/3: Provisioning core Azure infrastructure (bootstrap pass)..." -ForegroundColor Cyan
$deployJson = az deployment group create `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
                 bootstrapPlaceholders=true `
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

Write-Host "Step 2/3: Building and pushing container images in ACR ($acrName)..." -ForegroundColor Cyan
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
az acr build --registry $acrName --image "iot-sentinel-platform:latest" (Join-Path $repoRoot "platform")
az acr build --registry $acrName --image "iot-sentinel-dashboard:latest" (Join-Path $repoRoot "dashboard")
if ($Environment -eq "demo") {
    az acr build --registry $acrName --image "iot-sentinel-agent:latest" (Join-Path $repoRoot "agent")
}

Write-Host "Step 3/3: Switching Container Apps from bootstrap placeholder to IoT Sentinel images..." -ForegroundColor Cyan
$finalJson = az deployment group create `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
                 bootstrapPlaceholders=false `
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

$finalOutputs = ($finalJson | ConvertFrom-Json).properties.outputs

if ($Environment -eq "demo") {
    Write-Host "Triggering one-shot demo seeder job to populate 25 synthetic devices via Service Bus..." -ForegroundColor Cyan
    az containerapp job start --name "job-iotsentinel-demo-seeder" --resource-group $ResourceGroup --output none
}

Write-Host ""
Write-Host "Deployment finished!" -ForegroundColor Green
Write-Host "  Dashboard URL:       $($finalOutputs.dashboardUrl.value)"
Write-Host "  Service Bus:         $($finalOutputs.serviceBusNamespace.value)"
Write-Host "  Key Vault:           $($finalOutputs.keyVaultUri.value)"
Write-Host "  PostgreSQL server:   $($finalOutputs.postgresServerFqdn.value)"
Write-Host ""
Write-Host "Cost tip: stop PostgreSQL when not actively demoing:" -ForegroundColor Yellow
Write-Host "  az postgres flexible-server stop --resource-group $ResourceGroup --name $($finalOutputs.postgresServerFqdn.value.Split('.')[0])"
