using './main.bicep'

// Public Demo environment (synthetic 25-device demo mode only; zero real network data).
// Supply secrets via environment variables or Azure CLI flags at deploy time.
param environmentName = 'demo'
param baseName = 'iotsentinel'
param allowedSubnet = '192.168.1.0/24'
param authMode = 'local'
param monthlyBudgetUsd = 10
param imageTag = 'latest'
