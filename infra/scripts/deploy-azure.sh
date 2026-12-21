#!/usr/bin/env bash
set -euo pipefail

ENVIRONMENT="${1:-demo}"
LOCATION="${2:-westus3}"
BUDGET_EMAIL="${3:-}"
ALLOWED_SUBNET="${ALLOWED_SUBNET:-192.168.1.0/24}"
USE_MANAGED_POSTGRES="${USE_MANAGED_POSTGRES:-false}"
POSTGRES_SKU_NAME="${POSTGRES_SKU_NAME:-Standard_B1ms}"
POSTGRES_SKU_TIER="${POSTGRES_SKU_TIER:-Burstable}"
RESOURCE_GROUP="rg-iot-sentinel-${ENVIRONMENT}"

if [[ "$ENVIRONMENT" != "demo" && "$ENVIRONMENT" != "private" ]]; then
  echo "Usage: $0 <demo|private> [location] [budget-email]" >&2
  exit 1
fi

SUBSCRIPTION_ID="$(az account show --only-show-errors --query id -o tsv)"
az account show --only-show-errors --query "{name:name, id:id}" -o table
echo
echo "About to deploy IoT Sentinel ($ENVIRONMENT) to '$RESOURCE_GROUP' in '$LOCATION'."
echo "This creates billable Azure resources (ACR Basic, Service Bus Basic, Key Vault, Container Apps Consumption)."
read -r -p "Type YES to continue: " CONFIRM
if [[ "$CONFIRM" != "YES" ]]; then
  echo "Cancelled. No resources created."
  exit 0
fi

read -r -s -p "Enter strong PostgreSQL admin password (stored in Key Vault): " PG_PASSWORD
echo

AGENT_TOKEN="$(openssl rand -hex 32)"
JWT_SECRET="$(openssl rand -hex 32)"
BUDGET_START="$(date -u +%Y-%m-01)"
AUTH_MODE="local"
if [[ "$ENVIRONMENT" == "private" && -n "${ENTRA_TENANT_ID:-}" ]]; then
  AUTH_MODE="entra"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TEMPLATE_FILE="$SCRIPT_DIR/../bicep/main.bicep"

az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --only-show-errors --output none

ENV_NAME="cae-iotsentinel-${ENVIRONMENT}"
ENV_ID="/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/managedEnvironments/${ENV_NAME}"
if EXISTING_PROFILES="$(az resource show --ids "$ENV_ID" --api-version 2024-03-01 --only-show-errors --query "length(properties.workloadProfiles || \`[]\`)" -o tsv 2>/dev/null)"; then
  if [[ "$EXISTING_PROFILES" == "0" ]]; then
    echo "Replacing existing Express Container Apps Environment '$ENV_NAME' with WorkloadProfiles (Consumption)..."
    for APP_NAME in "ca-iotsentinel-${ENVIRONMENT}-platform" "ca-iotsentinel-${ENVIRONMENT}-dashboard"; do
      APP_ID="/subscriptions/${SUBSCRIPTION_ID}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/containerApps/${APP_NAME}"
      if az resource show --ids "$APP_ID" --api-version 2024-03-01 --only-show-errors --output none 2>/dev/null; then
        az resource delete --ids "$APP_ID" --api-version 2024-03-01 --only-show-errors --output none
      fi
    done
    az resource delete --ids "$ENV_ID" --api-version 2024-03-01 --only-show-errors --output none
  fi
fi

RUN_STAMP="$(date -u +%Y%m%d%H%M%S)"
STEP1_NAME="iot-sentinel-${ENVIRONMENT}-s1-${RUN_STAMP}"
STEP3_NAME="iot-sentinel-${ENVIRONMENT}-s3-${RUN_STAMP}"

echo "Step 1/3: Provisioning core Azure infrastructure (bootstrap pass)..."
az deployment group create \
  --name "$STEP1_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --template-file "$TEMPLATE_FILE" \
  --only-show-errors \
  --parameters environmentName="$ENVIRONMENT" \
               allowedSubnet="$ALLOWED_SUBNET" \
               authMode="$AUTH_MODE" \
               useManagedPostgres="$USE_MANAGED_POSTGRES" \
               postgresSkuName="$POSTGRES_SKU_NAME" \
               postgresSkuTier="$POSTGRES_SKU_TIER" \
               bootstrapPlaceholders=true \
               postgresAdminPassword="$PG_PASSWORD" \
               agentApiToken="$AGENT_TOKEN" \
               jwtSecret="$JWT_SECRET" \
               budgetAlertEmail="$BUDGET_EMAIL" \
               budgetStartDate="$BUDGET_START" \
               entraTenantId="${ENTRA_TENANT_ID:-}" \
               entraClientId="${ENTRA_CLIENT_ID:-}" \
               entraApiScope="${ENTRA_API_SCOPE:-}" \
  --output none

ACR_SERVER="$(az deployment group show -g "$RESOURCE_GROUP" -n "$STEP1_NAME" --only-show-errors --query properties.outputs.acrLoginServer.value -o tsv)"
ACR_NAME="${ACR_SERVER%%.*}"

echo "Step 2/3: Building and pushing container images to ACR ($ACR_NAME) using local Docker..."
az acr login --name "$ACR_NAME" --only-show-errors
docker build --platform linux/amd64 -t "${ACR_SERVER}/iot-sentinel-platform:latest" "$REPO_ROOT/platform"
docker push "${ACR_SERVER}/iot-sentinel-platform:latest"
docker build --platform linux/amd64 -t "${ACR_SERVER}/iot-sentinel-dashboard:latest" "$REPO_ROOT/dashboard"
docker push "${ACR_SERVER}/iot-sentinel-dashboard:latest"

echo "Step 3/3: Switching Container Apps to IoT Sentinel images..."
az deployment group create \
  --name "$STEP3_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --template-file "$TEMPLATE_FILE" \
  --only-show-errors \
  --parameters environmentName="$ENVIRONMENT" \
               allowedSubnet="$ALLOWED_SUBNET" \
               authMode="$AUTH_MODE" \
               useManagedPostgres="$USE_MANAGED_POSTGRES" \
               postgresSkuName="$POSTGRES_SKU_NAME" \
               postgresSkuTier="$POSTGRES_SKU_TIER" \
               bootstrapPlaceholders=false \
               postgresAdminPassword="$PG_PASSWORD" \
               agentApiToken="$AGENT_TOKEN" \
               jwtSecret="$JWT_SECRET" \
               budgetAlertEmail="$BUDGET_EMAIL" \
               budgetStartDate="$BUDGET_START" \
               entraTenantId="${ENTRA_TENANT_ID:-}" \
               entraClientId="${ENTRA_CLIENT_ID:-}" \
               entraApiScope="${ENTRA_API_SCOPE:-}" \
  --query properties.outputs

if [[ "$ENVIRONMENT" == "demo" && -x "$REPO_ROOT/agent/.venv/bin/iot-sentinel-agent" ]]; then
  echo "Waiting 15 seconds for platform startup, then seeding 25 demo devices via Azure Service Bus..."
  sleep 15
  SB_NAME="$(az deployment group show -g "$RESOURCE_GROUP" -n "$STEP3_NAME" --only-show-errors --query properties.outputs.serviceBusNamespaceName.value -o tsv)"
  SB_CONN="$(az servicebus queue authorization-rule keys list -g "$RESOURCE_GROUP" --namespace-name "$SB_NAME" --queue-name scan-reports --name HomeAgentSendOnly --only-show-errors --query primaryConnectionString -o tsv)"
  AZURE_SERVICEBUS_CONNECTION_STRING="$SB_CONN" "$REPO_ROOT/agent/.venv/bin/iot-sentinel-agent" \
    --demo --demo-two-step --subnet 192.168.1.0/24 --upload --transport servicebus --compact >/dev/null
  echo "Demo scan waves 1 and 2 published to Azure Service Bus ($SB_NAME)!"
fi
