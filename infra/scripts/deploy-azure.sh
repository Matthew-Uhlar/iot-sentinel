#!/usr/bin/env bash
set -euo pipefail

ENVIRONMENT="${1:-demo}"
LOCATION="${2:-eastus2}"
BUDGET_EMAIL="${3:-}"
ALLOWED_SUBNET="${ALLOWED_SUBNET:-192.168.1.0/24}"
RESOURCE_GROUP="rg-iot-sentinel-${ENVIRONMENT}"

if [[ "$ENVIRONMENT" != "demo" && "$ENVIRONMENT" != "private" ]]; then
  echo "Usage: $0 <demo|private> [location] [budget-email]" >&2
  exit 1
fi

az account show --query "{name:name, id:id}" -o table
echo
echo "About to deploy IoT Sentinel ($ENVIRONMENT) to '$RESOURCE_GROUP' in '$LOCATION'."
echo "This creates billable Azure resources (B1ms PostgreSQL, ACR Basic, Service Bus Basic, Key Vault, Container Apps)."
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
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

az group create --name "$RESOURCE_GROUP" --location "$LOCATION" --output none

az deployment group create \
  --resource-group "$RESOURCE_GROUP" \
  --parameters "$SCRIPT_DIR/../bicep/params.${ENVIRONMENT}.bicepparam" \
  --parameters allowedSubnet="$ALLOWED_SUBNET" \
               postgresAdminPassword="$PG_PASSWORD" \
               agentApiToken="$AGENT_TOKEN" \
               jwtSecret="$JWT_SECRET" \
               budgetAlertEmail="$BUDGET_EMAIL" \
               budgetStartDate="$BUDGET_START" \
               entraTenantId="${ENTRA_TENANT_ID:-}" \
               entraClientId="${ENTRA_CLIENT_ID:-}" \
               entraApiScope="${ENTRA_API_SCOPE:-}"

ACR_SERVER="$(az deployment group show -g "$RESOURCE_GROUP" -n main --query properties.outputs.acrLoginServer.value -o tsv 2>/dev/null || true)"
if [[ -n "$ACR_SERVER" ]]; then
  ACR_NAME="${ACR_SERVER%%.*}"
  az acr build --registry "$ACR_NAME" --image iot-sentinel-platform:latest "$REPO_ROOT/platform"
  az acr build --registry "$ACR_NAME" --image iot-sentinel-dashboard:latest "$REPO_ROOT/dashboard"
  if [[ "$ENVIRONMENT" == "demo" ]]; then
    az acr build --registry "$ACR_NAME" --image iot-sentinel-agent:latest "$REPO_ROOT/agent"
  fi
fi
