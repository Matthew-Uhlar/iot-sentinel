// IoT Sentinel Azure Infrastructure (Phase 5)
// Cost-optimized for Azure for Students ($100 credit):
//   - Container Apps Consumption plan
//   - Service Bus Basic tier with scan-reports and commands queues
//   - PostgreSQL 16: supports Azure Database for PostgreSQL Flexible Server
//     (useManagedPostgres=true) OR an in-pod postgres:16-alpine sidecar
//     (useManagedPostgres=false, default for Azure for Students regions where
//     Flexible Server SKUs are capacity-restricted)
//   - Key Vault with RBAC and User-Assigned Managed Identity (zero passwords in config)
//   - Monthly Azure Consumption Budget alert ($10 default)

targetScope = 'resourceGroup'

@allowed(['demo', 'private'])
param environmentName string = 'demo'

param location string = resourceGroup().location

@minLength(3)
@maxLength(16)
param baseName string = 'iotsentinel'

@description('Hard scope lock enforced by the platform API and Service Bus consumer.')
param allowedSubnet string = '192.168.1.0/24'

@allowed(['local', 'entra'])
param authMode string = 'local'

param entraTenantId string = ''
param entraClientId string = ''
param entraApiScope string = ''

@description('Set true to provision Azure Database for PostgreSQL Flexible Server; false uses a private PostgreSQL 16 sidecar inside the platform Container App.')
param useManagedPostgres bool = false

@description('PostgreSQL administrator username.')
param postgresAdminUser string = 'sentineladmin'

@secure()
@description('PostgreSQL administrator password (stored directly in Key Vault).')
param postgresAdminPassword string

@secure()
@description('Initial agent HTTP fallback token (stored in Key Vault).')
param agentApiToken string

@secure()
@description('Local JWT signing secret when authMode=local (stored in Key Vault).')
param jwtSecret string

@description('PostgreSQL Flexible Server SKU when useManagedPostgres=true.')
param postgresSkuName string = 'Standard_B1ms'

@allowed(['Burstable', 'GeneralPurpose'])
param postgresSkuTier string = 'Burstable'

@description('Container image tag to deploy from ACR.')
param imageTag string = 'latest'

@description('Use Microsoft quickstart image during initial bootstrap before ACR images are built.')
param bootstrapPlaceholders bool = false

@description('Optional email for Azure monthly budget alerts.')
param budgetAlertEmail string = ''

@description('Monthly Azure spending alert threshold in USD.')
param monthlyBudgetUsd int = 10

@description('Start date (YYYY-MM-01) for the monthly consumption budget.')
param budgetStartDate string = '2026-12-01'

var suffix = uniqueString(resourceGroup().id, environmentName)
var namePrefix = '${baseName}-${environmentName}'
var acrName = toLower(replace('${baseName}${environmentName}${substring(suffix, 0, 6)}', '-', ''))
var keyVaultName = 'kv-${substring(namePrefix, 0, min(length(namePrefix), 14))}-${substring(suffix, 0, 5)}'
var sbNamespaceName = 'sb-${namePrefix}-${substring(suffix, 0, 6)}'
var pgServerName = 'pg-${namePrefix}-${substring(suffix, 0, 6)}'
var pgDbName = environmentName == 'demo' ? 'iot_sentinel_demo' : 'iot_sentinel_private'
var placeholderImage = 'mcr.microsoft.com/k8se/quickstart:latest'
var platformImage = bootstrapPlaceholders ? placeholderImage : '${acr.properties.loginServer}/iot-sentinel-platform:${imageTag}'
var dashboardImage = bootstrapPlaceholders ? placeholderImage : '${acr.properties.loginServer}/iot-sentinel-dashboard:${imageTag}'
var springProfiles = authMode == 'entra' ? 'azure,entra' : 'azure'
var effectivePostgresHost = useManagedPostgres ? postgres.properties.fullyQualifiedDomainName : '127.0.0.1'
var effectivePostgresSsl = useManagedPostgres ? 'require' : 'disable'

// Built-in Azure RBAC role definition IDs
var roleAcrPull = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
var roleKvSecretsUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var roleSbDataReceiver = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4f6d3b9b-027b-4f4c-9142-0e5a2a2247e0')
var roleSbDataSender = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '69a216fc-b8fb-44d8-bc22-1f3c2cd27a39')

resource managedIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${namePrefix}'
  location: location
}

resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: acrName
  location: location
  sku: {
    name: 'Basic'
  }
  properties: {
    adminUserEnabled: false
  }
}

resource acrPullAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, managedIdentity.id, roleAcrPull)
  scope: acr
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleAcrPull
  }
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-${namePrefix}'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource containerAppsEnv 'Microsoft.App/managedEnvironments@2026-07-01' = {
  name: 'cae-${namePrefix}'
  location: location
  properties: {
    environmentMode: 'WorkloadProfiles'
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
  }
}

resource kvSecretsUserAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, managedIdentity.id, roleKvSecretsUser)
  scope: keyVault
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleKvSecretsUser
  }
}

resource kvPostgresPassword 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: keyVault
  name: 'postgres-password'
  properties: {
    value: postgresAdminPassword
  }
}

resource kvAgentToken 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: keyVault
  name: 'agent-api-token'
  properties: {
    value: agentApiToken
  }
}

resource kvJwtSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: keyVault
  name: 'jwt-secret'
  properties: {
    value: jwtSecret
  }
}

resource serviceBus 'Microsoft.ServiceBus/namespaces@2022-10-01-preview' = {
  name: sbNamespaceName
  location: location
  sku: {
    name: 'Basic'
    tier: 'Basic'
  }
}

resource scanReportsQueue 'Microsoft.ServiceBus/namespaces/queues@2022-10-01-preview' = {
  parent: serviceBus
  name: 'scan-reports'
  properties: {
    maxDeliveryCount: 5
    deadLetteringOnMessageExpiration: true
    lockDuration: 'PT1M'
    defaultMessageTimeToLive: 'P1D'
  }
}

resource commandsQueue 'Microsoft.ServiceBus/namespaces/queues@2022-10-01-preview' = {
  parent: serviceBus
  name: 'commands'
  properties: {
    maxDeliveryCount: 5
    deadLetteringOnMessageExpiration: true
    lockDuration: 'PT1M'
    defaultMessageTimeToLive: 'P1D'
  }
}

// Revocable least-privilege Send-only policy for the home agent on scan-reports
resource agentSendRule 'Microsoft.ServiceBus/namespaces/queues/authorizationRules@2022-10-01-preview' = {
  parent: scanReportsQueue
  name: 'HomeAgentSendOnly'
  properties: {
    rights: ['Send']
  }
}

// Revocable least-privilege Listen-only policy for the home agent on commands
resource agentListenCommandsRule 'Microsoft.ServiceBus/namespaces/queues/authorizationRules@2022-10-01-preview' = {
  parent: commandsQueue
  name: 'HomeAgentListenOnly'
  properties: {
    rights: ['Listen']
  }
}

resource sbReceiverAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(serviceBus.id, managedIdentity.id, roleSbDataReceiver)
  scope: serviceBus
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleSbDataReceiver
  }
}

resource sbSenderAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(serviceBus.id, managedIdentity.id, roleSbDataSender)
  scope: serviceBus
  properties: {
    principalId: managedIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: roleSbDataSender
  }
}

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = if (useManagedPostgres) {
  name: pgServerName
  location: location
  sku: {
    name: postgresSkuName
    tier: postgresSkuTier
  }
  properties: {
    version: '16'
    administratorLogin: postgresAdminUser
    administratorLoginPassword: postgresAdminPassword
    storage: {
      storageSizeGB: 32
    }
    backup: {
      backupRetentionDays: 7
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: 'Disabled'
    }
  }
}

resource postgresFirewallAzure 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2023-12-01-preview' = if (useManagedPostgres) {
  parent: postgres
  name: 'AllowAzureServices'
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '0.0.0.0'
  }
}

resource postgresDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2023-12-01-preview' = if (useManagedPostgres) {
  parent: postgres
  name: pgDbName
}

var platformContainer = {
  name: 'platform'
  image: platformImage
  resources: {
    cpu: json('0.5')
    memory: '1Gi'
  }
  env: [
    { name: 'SPRING_PROFILES_ACTIVE', value: springProfiles }
    { name: 'POSTGRES_HOST', value: effectivePostgresHost }
    { name: 'POSTGRES_PORT', value: '5432' }
    { name: 'POSTGRES_DB', value: pgDbName }
    { name: 'POSTGRES_USER', value: postgresAdminUser }
    { name: 'POSTGRES_PASSWORD', secretRef: 'postgres-password' }
    { name: 'POSTGRES_SSL_MODE', value: effectivePostgresSsl }
    { name: 'AGENT_API_TOKEN', secretRef: 'agent-api-token' }
    { name: 'JWT_SECRET', secretRef: 'jwt-secret' }
    { name: 'ALLOWED_SUBNET', value: allowedSubnet }
    { name: 'AUTH_MODE', value: authMode }
    { name: 'ENTRA_TENANT_ID', value: entraTenantId }
    { name: 'ENTRA_CLIENT_ID', value: entraClientId }
    { name: 'ENTRA_API_SCOPE', value: entraApiScope }
    { name: 'AZURE_SERVICEBUS_ENABLED', value: 'true' }
    { name: 'AZURE_SERVICEBUS_NAMESPACE', value: '${serviceBus.name}.servicebus.windows.net' }
    { name: 'AZURE_SERVICEBUS_SCAN_QUEUE', value: 'scan-reports' }
    { name: 'AZURE_SERVICEBUS_COMMAND_QUEUE', value: 'commands' }
    { name: 'AZURE_CLIENT_ID', value: managedIdentity.properties.clientId }
  ]
}

var postgresSidecarContainer = {
  name: 'postgres'
  image: 'postgres:16-alpine'
  resources: {
    cpu: json('0.25')
    memory: '0.5Gi'
  }
  env: [
    { name: 'POSTGRES_DB', value: pgDbName }
    { name: 'POSTGRES_USER', value: postgresAdminUser }
    { name: 'POSTGRES_PASSWORD', secretRef: 'postgres-password' }
  ]
}

resource platformApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-${namePrefix}-platform'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  dependsOn: [
    acrPullAssignment
    kvSecretsUserAssignment
    sbReceiverAssignment
    sbSenderAssignment
  ]
  properties: {
    managedEnvironmentId: containerAppsEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: false
        targetPort: 8080
        transport: 'auto'
      }
      registries: [
        {
          server: acr.properties.loginServer
          identity: managedIdentity.id
        }
      ]
      // During initial bootstrap (Step 1/3), pass @secure() values to avoid any
      // first-minute Key Vault RBAC propagation race. During the final pass (Step 3/3),
      // switch to Key Vault secret references using the User-Assigned Managed Identity.
      secrets: bootstrapPlaceholders
        ? [
            {
              name: 'postgres-password'
              value: postgresAdminPassword
            }
            {
              name: 'agent-api-token'
              value: agentApiToken
            }
            {
              name: 'jwt-secret'
              value: jwtSecret
            }
          ]
        : [
            {
              name: 'postgres-password'
              keyVaultUrl: kvPostgresPassword.properties.secretUri
              identity: managedIdentity.id
            }
            {
              name: 'agent-api-token'
              keyVaultUrl: kvAgentToken.properties.secretUri
              identity: managedIdentity.id
            }
            {
              name: 'jwt-secret'
              keyVaultUrl: kvJwtSecret.properties.secretUri
              identity: managedIdentity.id
            }
          ]
    }
    template: {
      containers: (bootstrapPlaceholders || useManagedPostgres)
        ? [platformContainer]
        : [platformContainer, postgresSidecarContainer]
      scale: {
        // Keep 1 replica warm when using in-pod sidecar Postgres; scale to 0 during bootstrap or with managed Postgres
        minReplicas: (bootstrapPlaceholders || useManagedPostgres) ? 0 : 1
        maxReplicas: useManagedPostgres ? 2 : 1
      }
    }
  }
}

resource dashboardApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-${namePrefix}-dashboard'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${managedIdentity.id}': {}
    }
  }
  dependsOn: [
    acrPullAssignment
  ]
  properties: {
    managedEnvironmentId: containerAppsEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true
        targetPort: 80
        transport: 'auto'
      }
      registries: [
        {
          server: acr.properties.loginServer
          identity: managedIdentity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'dashboard'
          image: dashboardImage
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'PLATFORM_UPSTREAM', value: 'https://${platformApp.properties.configuration.ingress.fqdn}' }
          ]
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 2
      }
    }
  }
}

// Monthly spending budget alert ($10 USD default)
resource monthlyBudget 'Microsoft.Consumption/budgets@2023-05-01' = if (!empty(budgetAlertEmail)) {
  name: 'budget-${namePrefix}'
  properties: {
    category: 'Cost'
    amount: monthlyBudgetUsd
    timeGrain: 'Monthly'
    timePeriod: {
      startDate: budgetStartDate
    }
    notifications: {
      Alert50Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 50
        contactEmails: [budgetAlertEmail]
      }
      Alert80Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 80
        contactEmails: [budgetAlertEmail]
      }
      Alert100Percent: {
        enabled: true
        operator: 'GreaterThan'
        threshold: 100
        contactEmails: [budgetAlertEmail]
      }
    }
  }
}

output acrLoginServer string = acr.properties.loginServer
output keyVaultUri string = keyVault.properties.vaultUri
output serviceBusNamespaceName string = serviceBus.name
output serviceBusNamespace string = '${serviceBus.name}.servicebus.windows.net'
output postgresMode string = useManagedPostgres ? 'managed-flexible-server' : 'in-pod-postgres-16-sidecar'
output dashboardUrl string = 'https://${dashboardApp.properties.configuration.ingress.fqdn}'
output platformInternalFqdn string = platformApp.properties.configuration.ingress.fqdn
