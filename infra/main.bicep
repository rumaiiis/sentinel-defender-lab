// Microsoft Sentinel Detection Lab - Main Bicep Template
// Deploys: Log Analytics workspace, Microsoft Sentinel, data collection rules

targetScope = 'resourceGroup'

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Name of the Log Analytics workspace.')
param workspaceName string

@description('Log Analytics SKU.')
@allowed([
  'PerGB2018'
  'Free'
  'CapacityReservation'
])
param workspaceSku string = 'PerGB2018'

@description('Data retention in days (30-730). Free tier supports 7 days only.')
@minValue(30)
@maxValue(730)
param retentionInDays int = 90

@description('Tags applied to every resource.')
param tags object = {
  project: 'sentinel-defender-lab'
  environment: 'lab'
}

// ---------------------------------------------------------------------------
// Log Analytics Workspace
// ---------------------------------------------------------------------------

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: workspaceSku
    }
    retentionInDays: retentionInDays
    features: {
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

// ---------------------------------------------------------------------------
// Microsoft Sentinel Onboarding
// ---------------------------------------------------------------------------

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

// ---------------------------------------------------------------------------
// Windows Security Events via AMA - Data Collection Rule
// ---------------------------------------------------------------------------

resource windowsSecurityDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-windows-security-events'
  location: location
  tags: tags
  properties: {
    dataSources: {
      windowsEventLogs: [
        {
          name: 'windowsSecurityEvents'
          streams: [
            'Microsoft-SecurityEvent'
          ]
          xPathQueries: [
            'Security!*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4720 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4735 or EventID=4740 or EventID=4756 or EventID=4767 or EventID=4771 or EventID=4776 or EventID=5140 or EventID=5145)]]'
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          workspaceResourceId: workspace.id
          name: 'sentinelWorkspace'
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-SecurityEvent'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
    ]
  }
}

// ---------------------------------------------------------------------------
// Sysmon Events via AMA - Data Collection Rule
// ---------------------------------------------------------------------------

resource sysmonDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-sysmon-events'
  location: location
  tags: tags
  properties: {
    dataSources: {
      windowsEventLogs: [
        {
          name: 'sysmonEvents'
          streams: [
            'Microsoft-WindowsEvent'
          ]
          xPathQueries: [
            'Microsoft-Windows-Sysmon/Operational!*'
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          workspaceResourceId: workspace.id
          name: 'sentinelWorkspace'
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-WindowsEvent'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
    ]
  }
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

output workspaceId string = workspace.id
output workspaceName string = workspace.name
output sentinelName string = sentinel.name
output windowsSecurityDcrId string = windowsSecurityDcr.id
output sysmonDcrId string = sysmonDcr.id
