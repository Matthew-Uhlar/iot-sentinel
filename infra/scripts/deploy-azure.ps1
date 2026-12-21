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
    [string]$PostgresSkuName = "",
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

# Auto-select the smallest available Burstable PostgreSQL 16 SKU in the target region
if ([string]::IsNullOrWhiteSpace($PostgresSkuName)) {
    Write-Host "Checking available PostgreSQL Flexible Server SKUs in '$Location'..." -ForegroundColor Cyan
    $availableSkus = @(az postgres flexible-server list-skus --location $Location --only-show-errors `
        --query "[0].supportedFlexibleServerEditions[?name=='Burstable'].supportedServerSkus[].name" `
        -o tsv)
    $preferred = @("Standard_B1ms", "Standard_B2s", "Standard_B2ms", "Standard_B1s")
    foreach ($candidate in $preferred) {
        if ($availableSkus -contains $candidate) {
            $PostgresSkuName = $candidate
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($PostgresSkuName)) {
        $gpSkus = @(az postgres flexible-server list-skus --location $Location --only-show-errors `
            --query "[0].supportedFlexibleServerEditions[?name=='GeneralPurpose'].supportedServerSkus[].name" `
            -o tsv)
        if ($gpSkus.Count -gt 0) {
            $PostgresSkuName = $gpSkus[0]
            $PostgresSkuTier = "GeneralPurpose"
        } else {
            $PostgresSkuName = "Standard_B1ms"
        }
    }
    Write-Host "Selected PostgreSQL SKU: $PostgresSkuName ($PostgresSkuTier)" -ForegroundColor Green
}

Write-Host ""
Write-Host "This will provision Azure resources in resource group '$ResourceGroup' ($Location):" -ForegroundColor Yellow
Write-Host "  - Azure Container Registry (Basic)"
Write-Host "  - Azure Container Apps Environment (scale-to-zero Consumption)"
Write-Host "  - Azure Service Bus Basic (scan-reports and commands queues)"
Write-Host "  - Azure Database for PostgreSQL Flexible Server ($PostgresSkuName / $PostgresSkuTier)"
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
if ($LASTEXITCODE -ne 0) { throw "Failed to create resource group '$ResourceGroup'." }

$templateFile = Join-Path $PSScriptRoot "..\bicep\main.bicep"
$budgetStart = (Get-Date -Day 1).ToString("yyyy-MM-01")

Write-Host "Step 1/3: Provisioning core Azure infrastructure (bootstrap pass)..." -ForegroundColor Cyan
$deployJson = az deployment group create `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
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

Write-Host "Step 2/3: Building and pushing container images in ACR ($acrName)..." -ForegroundColor Cyan
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
az acr build --registry $acrName --image "iot-sentinel-platform:latest" (Join-Path $repoRoot "platform")
if ($LASTEXITCODE -ne 0) { throw "Failed to build iot-sentinel-platform image in ACR." }
az acr build --registry $acrName --image "iot-sentinel-dashboard:latest" (Join-Path $repoRoot "dashboard")
if ($LASTEXITCODE -ne 0) { throw "Failed to build iot-sentinel-dashboard image in ACR." }

Write-Host "Step 3/3: Switching Container Apps from bootstrap placeholder to IoT Sentinel images..." -ForegroundColor Cyan
$finalJson = az deployment group create `
    --resource-group $ResourceGroup `
    --template-file $templateFile `
    --parameters environmentName=$Environment `
                 allowedSubnet=$AllowedSubnet `
                 authMode=$authMode `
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
        Write-Host "Seeding 25 synthetic demo devices via Azure Service Bus ($sbName)..." -ForegroundColor Cyan
        $sbConn = az servicebus queue authorization-rule keys list `
            --resource-group $ResourceGroup `
            --namespace-name $sbName `
            --queue-name scan-reports `
            --name HomeAgentSendOnly `
            --query primaryConnectionString -o tsv
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($sbConn)) {
            $env:AZURE_SERVICEBUS_CONNECTION_STRING = $sbConn
            & $agentExe --demo --demo-two-step --subnet 192.168.1.0/24 --upload --transport servicebus --compact | Out-Null
            Remove-Item Env:\AZURE_SERVICEBUS_CONNECTION_STRING -ErrorAction SilentlyContinue
            Write-Host "Demo scan waves 1 and 2 published to Azure Service Bus!" -ForegroundColor Green
        }
    }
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
