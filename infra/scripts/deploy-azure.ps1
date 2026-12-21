<#
.SYNOPSIS
Deploys IoT Sentinel (demo or private) to Azure using Bicep with interactive cost confirmation.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\infra\scripts\deploy-azure.ps1 -Environment demo -Location westus3 -BudgetEmail you@example.com
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("demo", "private")]
    [string]$Environment,

    [string]$Location = "westus3",
    [string]$ResourceGroup = "rg-iot-sentinel-$Environment",
    [string]$AllowedSubnet = "192.168.1.0/24",
    [switch]$UseManagedPostgres,
    [string]$PostgresSkuName = "Standard_B1ms",
    [string]$PostgresSkuTier = "Burstable",
    [string]$BudgetEmail = "",
    [int]$MonthlyBudgetUsd = 10,
    [string]$EntraTenantId = "",
    [string]$EntraClientId = "",
    [string]$EntraApiScope = ""
)

# Windows PowerShell 5.1 treats any native CLI stderr warning as terminating when
# ErrorActionPreference=Stop, so use Continue and check $LASTEXITCODE explicitly.
$ErrorActionPreference = "Continue"

Write-Host "Checking Azure CLI login..." -ForegroundColor Cyan
$account = az account show --only-show-errors --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "Please run 'az login' first." }
Write-Host "Active subscription: $($account.name) ($($account.id))" -ForegroundColor Green

$useManagedStr = if ($UseManagedPostgres) { "true" } else { "false" }
$dbDescription = if ($UseManagedPostgres) {
    "Azure Database for PostgreSQL Flexible Server ($PostgresSkuName / $PostgresSkuTier)"
} else {
    "PostgreSQL 16 private in-pod sidecar inside platform Container App (student-credit friendly)"
}

Write-Host ""
Write-Host "This will provision Azure resources in resource group '$ResourceGroup' ($Location):" -ForegroundColor Yellow
Write-Host "  - Azure Container Registry (Basic)"
Write-Host "  - Azure Container Apps Environment (Consumption)"
Write-Host "  - Azure Service Bus Basic (scan-reports and commands queues)"
Write-Host "  - Database: $dbDescription"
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

az group create --name $ResourceGroup --location $Location --only-show-errors --output none
if ($LASTEXITCODE -ne 0) { throw "Failed to create resource group '$ResourceGroup'." }

# Azure Container Apps Express environments cannot be upgraded to WorkloadProfiles in-place.
# If an earlier run created an Express environment, replace only the environment (keeping Key Vault, ACR, and Service Bus intact).
$envName = "cae-iotsentinel-$Environment"
$envId = "/subscriptions/$($account.id)/resourceGroups/$ResourceGroup/providers/Microsoft.App/managedEnvironments/$envName"
$existingEnvJson = az resource show --ids $envId --api-version 2024-03-01 --only-show-errors --output json 2>$null
if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingEnvJson)) {
    $existingEnv = $existingEnvJson | ConvertFrom-Json
    $hasWorkloadProfiles = ($null -ne $existingEnv.properties.workloadProfiles) -and ($existingEnv.properties.workloadProfiles.Count -gt 0)
    if (-not $hasWorkloadProfiles) {
        Write-Host "Replacing existing Express Container Apps Environment '$envName' with a WorkloadProfiles (Consumption) environment..." -ForegroundColor Yellow
        foreach ($appName in @("ca-iotsentinel-$Environment-platform", "ca-iotsentinel-$Environment-dashboard")) {
            $appId = "/subscriptions/$($account.id)/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$appName"
            az resource show --ids $appId --api-version 2024-03-01 --only-show-errors --output none 2>$null
            if ($LASTEXITCODE -eq 0) {
                az resource delete --ids $appId --api-version 2024-03-01 --only-show-errors --output none
            }
        }
        az resource delete --ids $envId --api-version 2024-03-01 --only-show-errors --output none
        if ($LASTEXITCODE -ne 0) { throw "Failed to delete existing Express Container Apps Environment '$envName'." }
    }
}

$templateFile = Join-Path $PSScriptRoot "..\bicep\main.bicep"
$budgetStart = (Get-Date -Day 1).ToString("yyyy-MM-01")

$runStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmss")
$step1Name = "iot-sentinel-$Environment-s1-$runStamp"
$step3Name = "iot-sentinel-$Environment-s3-$runStamp"

Write-Host "Step 1/3: Provisioning core Azure infrastructure (bootstrap pass)..." -ForegroundColor Cyan
$deployJson = az deployment group create `
    --name $step1Name `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --only-show-errors `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
                 useManagedPostgres=$useManagedStr `
                 postgresSkuName=$PostgresSkuName `
                 postgresSkuTier=$PostgresSkuTier `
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
if ($LASTEXITCODE -ne 0) { throw "Step 1/3 Azure Bicep bootstrap deployment failed." }

$outputs = ($deployJson | ConvertFrom-Json).properties.outputs
$acrServer = $outputs.acrLoginServer.value
$acrName = $acrServer.Split(".")[0]

Write-Host "Step 2/3: Building and pushing container images to ACR ($acrName) using local Docker..." -ForegroundColor Cyan
docker info --format "{{.ServerVersion}}" *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Desktop is not running. Start Docker Desktop, wait until it is ready, then re-run this script."
}
az acr login --name $acrName --only-show-errors
if ($LASTEXITCODE -ne 0) { throw "Failed to authenticate Docker to ACR ($acrName)." }

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$platformImageTag = "$acrServer/iot-sentinel-platform:latest"
$dashboardImageTag = "$acrServer/iot-sentinel-dashboard:latest"

docker build --platform linux/amd64 -t $platformImageTag (Join-Path $repoRoot "platform")
if ($LASTEXITCODE -ne 0) { throw "Failed to build iot-sentinel-platform Docker image." }
docker push $platformImageTag
if ($LASTEXITCODE -ne 0) { throw "Failed to push iot-sentinel-platform image to ACR." }

docker build --platform linux/amd64 -t $dashboardImageTag (Join-Path $repoRoot "dashboard")
if ($LASTEXITCODE -ne 0) { throw "Failed to build iot-sentinel-dashboard Docker image." }
docker push $dashboardImageTag
if ($LASTEXITCODE -ne 0) { throw "Failed to push iot-sentinel-dashboard image to ACR." }

Write-Host "Step 3/3: Switching Container Apps from bootstrap placeholder to IoT Sentinel images..." -ForegroundColor Cyan
$finalJson = az deployment group create `
    --name $step3Name `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --only-show-errors `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
                 useManagedPostgres=$useManagedStr `
                 postgresSkuName=$PostgresSkuName `
                 postgresSkuTier=$PostgresSkuTier `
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
if ($LASTEXITCODE -ne 0) { throw "Step 3/3 final Container Apps deployment failed." }

$finalOutputs = ($finalJson | ConvertFrom-Json).properties.outputs
$sbName = $finalOutputs.serviceBusNamespaceName.value

if ($Environment -eq "demo") {
    $agentExe = Join-Path $repoRoot "agent\.venv\Scripts\iot-sentinel-agent.exe"
    if (Test-Path $agentExe) {
        Write-Host "Waiting 15 seconds for platform container to finish Flyway startup, then seeding 25 demo devices via Azure Service Bus..." -ForegroundColor Cyan
        Start-Sleep -Seconds 15
        $sbConn = az servicebus queue authorization-rule keys list `
            --resource-group $ResourceGroup `
            --namespace-name $sbName `
            --queue-name scan-reports `
            --name HomeAgentSendOnly `
            --only-show-errors `
            --query primaryConnectionString -o tsv
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($sbConn)) {
            $env:AZURE_SERVICEBUS_CONNECTION_STRING = $sbConn
            & $agentExe --demo --demo-two-step --subnet 192.168.1.0/24 --upload --transport servicebus --compact | Out-Null
            $seedExitCode = $LASTEXITCODE
            Remove-Item Env:\AZURE_SERVICEBUS_CONNECTION_STRING -ErrorAction SilentlyContinue
            if ($seedExitCode -eq 0) {
                Write-Host "Demo scan waves 1 and 2 published to Azure Service Bus ($sbName)!" -ForegroundColor Green
            } else {
                Write-Host "Warning: Demo seed exited with code $seedExitCode. Ensure agent dependencies are up to date (pip install -e ./agent)." -ForegroundColor Yellow
            }
        }
    }
}

Write-Host ""
Write-Host "Deployment finished!" -ForegroundColor Green
Write-Host "  Dashboard URL:  $($finalOutputs.dashboardUrl.value)"
Write-Host "  Service Bus:    $($finalOutputs.serviceBusNamespace.value)"
Write-Host "  Key Vault:      $($finalOutputs.keyVaultUri.value)"
Write-Host "  Database mode:  $($finalOutputs.postgresMode.value)"
Write-Host ""
Write-Host "Sign in to the demo dashboard with: admin / admin-local-dev (or viewer / viewer-local-dev)" -ForegroundColor Cyan
