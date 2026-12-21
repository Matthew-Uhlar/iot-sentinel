using './main.bicep'

// Private real-network environment (Entra ID with MFA, no demo-agent job, never linked publicly).
// Supply entraTenantId, entraClientId, entraApiScope, allowedSubnet and secrets at deploy time.
param environmentName = 'private'
param baseName = 'iotsentinel'
param authMode = 'entra'
param monthlyBudgetUsd = 10
param imageTag = 'latest'
