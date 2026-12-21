# Azure Infrastructure (`infra/`)

*Status: Phase 5 Bicep templates, deployment scripts, Service Bus wiring and Entra ID integration are implemented and verified locally. Live Azure provisioning waits for your Azure for Students activation and explicit confirmation.*

## Why Bicep instead of Terraform

Azure Bicep compiles directly to ARM templates with **no `.tfstate` state files**, eliminating the risk of accidentally leaking state files or secrets into Git. Every Azure resource, Managed Identity RBAC assignment, Key Vault secret reference and monthly budget alert lives declaratively in [bicep/main.bicep](bicep/main.bicep).

## Cost-control design (Azure for Students \$100 credit)

- **Azure Container Apps (`Consumption`):** Both `platform` and `dashboard` set `minReplicas: 0` so they scale to zero when idle.
- **Azure Service Bus (`Basic`):** Costs pennies per month at home scan volume and provides `scan-reports` and `commands` queues with dead-lettering (`maxDeliveryCount: 5`).
- **Azure Database for PostgreSQL (`Standard_B1ms`):** Smallest burstable tier (32 GB). This is the main ongoing cost (~$12 to $15/month if left running 24/7), so stop it whenever you are not actively demoing or interviewing:
  ```powershell
  az postgres flexible-server stop --resource-group rg-iot-sentinel-demo --name <pg-server-name>
  az postgres flexible-server start --resource-group rg-iot-sentinel-demo --name <pg-server-name>
  ```
- **Monthly Budget Alert:** Provisioned directly inside `main.bicep` (default **\$10/month**, emailing at 50%, 80% and 100%).

## Two separate environments

1. **Public Demo (`params.demo.bicepparam`):** Runs in `DEMO_MODE=true` with the one-shot `job-iotsentinel-demo-seeder` Container Apps Job publishing 25 synthetic devices to `scan-reports`. Zero real home network data ever touches this environment.
2. **Private Real Home Network (`params.private.bicepparam`):** Runs with `authMode = 'entra'` (Microsoft Entra ID with MFA), no demo seeder job and never linked publicly.

## Step-by-step Azure deployment (when ready)

### 1. Activate Azure for Students and sign in
1. Activate your Azure for Students credit at https://azure.microsoft.com/free/students/ (no credit card required).
2. Install Azure CLI on Windows (`winget install -e --id Microsoft.AzureCLI`) and sign in:
   ```powershell
   az login
   ```

### 2. Deploy the Public Demo environment
```powershell
.\infra\scripts\deploy-azure.ps1 -Environment demo -Location eastus2 -BudgetEmail your@email.com
```
Then trigger the one-shot demo seeder job once to populate the 25 synthetic devices via Service Bus:
```powershell
az containerapp job start --name job-iotsentinel-demo-seeder --resource-group rg-iot-sentinel-demo
```

### 3. Register Microsoft Entra ID (MFA) for your Private environment
1. In the Azure Portal, open **Microsoft Entra ID > App registrations > New registration** (`iot-sentinel-private`, Single tenant, SPA redirect URI set to your private dashboard HTTPS URL).
2. Under **App roles**, create two roles: `Admin` and `Viewer`. Under **Expose an API**, add scope `api://<client-id>/access_as_user`.
3. Under **Enterprise applications > iot-sentinel-private > Users and groups**, assign your account the `Admin` role and enable MFA via Microsoft Entra Security Defaults or Conditional Access.
4. Deploy the private environment passing `-Environment private -EntraTenantId <tid> -EntraClientId <cid> -EntraApiScope api://<cid>/access_as_user`.

### 4. Point your Windows home agent to Azure Service Bus
Retrieve the revocable Send-only SAS connection string for the `scan-reports` queue (never commit it; store only in your local git-ignored `.env`):
```powershell
az servicebus queue authorization-rule keys list `
  --resource-group rg-iot-sentinel-private `
  --namespace-name <sb-namespace> `
  --queue-name scan-reports `
  --name HomeAgentSendOnly `
  --query primaryConnectionString -o tsv
```
Add `AZURE_SERVICEBUS_CONNECTION_STRING=<value>` to your local `.env`, then run your Windows home agent:
```powershell
.\.venv\Scripts\iot-sentinel-agent.exe --env-file ..\.env --real --upload --transport servicebus
```
The agent sends reports outbound over HTTPS WebSockets (port 443). The Spring Boot platform consumes them using Managed Identity with idempotent deduplication and dead-lettering.
