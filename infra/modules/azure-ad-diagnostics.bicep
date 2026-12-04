// Azure AD / Entra ID Diagnostics Lab Scenario
// Configures diagnostic settings to send sign-in and audit logs to Sentinel
// Use case: Identity threat detection (brute force, impossible travel, MFA bypass)

targetScope = 'resourceGroup'

@description('Log Analytics workspace resource ID.')
param workspaceId string

@description('Diagnostic setting name.')
param diagnosticSettingName string = 'sentinel-entra-logs'

@description('Enable sign-in log categories.')
param enableSignInLogs bool = true

@description('Enable audit log categories.')
param enableAuditLogs bool = true

@description('Enable non-interactive sign-in logs.')
param enableNonInteractiveLogs bool = true

@description('Enable service principal sign-in logs.')
param enableServicePrincipalLogs bool = true

param tags object = {
  project: 'sentinel-defender-lab'
  scenario: 'entra-diagnostics'
  environment: 'lab'
}

// Note: Entra ID diagnostic settings require tenant-level access.
// This template creates the workspace-side configuration.
// The actual diagnostic setting must be created via:
//   az monitor diagnostic-settings create \
//     --name sentinel-entra-logs \
//     --resource "/providers/Microsoft.aadiam/diagnosticSettings" \
//     --workspace <workspace-id> \
//     --logs '[{"category":"SignInLogs","enabled":true},{"category":"AuditLogs","enabled":true}]'

// Placeholder resource to track the scenario in the deployment
resource marker 'Microsoft.Resources/deployments@2024-03-01' = {
  name: 'entra-diagnostics-marker'
  properties: {
    mode: 'Incremental'
    template: {
      '$schema': 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
      contentVersion: '1.0.0.0'
      resources: []
      outputs: {
        note: {
          type: 'string'
          value: 'Entra ID diagnostics require tenant-level az monitor command. See module comments.'
        }
        categories: {
          type: 'array'
          value: [
            enableSignInLogs ? 'SignInLogs' : ''
            enableAuditLogs ? 'AuditLogs' : ''
            enableNonInteractiveLogs ? 'NonInteractiveUserSignInLogs' : ''
            enableServicePrincipalLogs ? 'ServicePrincipalSignInLogs' : ''
          ]
        }
      }
    }
  }
}

output setupCommand string = 'az monitor diagnostic-settings create --name ${diagnosticSettingName} --resource /providers/Microsoft.aadiam/diagnosticSettings --workspace ${workspaceId}'
