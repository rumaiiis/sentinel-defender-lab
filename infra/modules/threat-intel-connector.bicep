// Threat Intelligence Platform Connector Lab Scenario
// Configures the Microsoft Sentinel TI connector and a custom TI upload table
// Use case: IOC matching, threat feed integration, TI-enriched alerts

targetScope = 'resourceGroup'

@description('Azure region.')
param location string = resourceGroup().location

@description('Log Analytics workspace resource ID.')
param workspaceId string

@description('Log Analytics workspace name.')
param workspaceName string

param tags object = {
  project: 'sentinel-defender-lab'
  scenario: 'threat-intel'
  environment: 'lab'
}

// Custom log table for uploading threat indicators via Data Collection API
resource tiTable 'Microsoft.OperationalInsights/workspaces/tables@2023-09-01' = {
  name: '${workspaceName}/Custom_ThreatIntel_CL'
  properties: {
    schema: {
      name: 'Custom_ThreatIntel_CL'
      columns: [
        { name: 'TimeGenerated', type: 'datetime' }
        { name: 'IndicatorType', type: 'string' }
        { name: 'IndicatorValue', type: 'string' }
        { name: 'ThreatType', type: 'string' }
        { name: 'Confidence', type: 'int' }
        { name: 'Source', type: 'string' }
        { name: 'ExpirationDateTime', type: 'datetime' }
        { name: 'Description', type: 'string' }
        { name: 'Tags', type: 'string' }
      ]
    }
    retentionInDays: 90
  }
}

// DCR for ingesting custom TI data
resource tiDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-custom-threat-intel'
  location: location
  tags: tags
  properties: {
    dataSources: {}
    destinations: {
      logAnalytics: [
        {
          workspaceResourceId: workspaceId
          name: 'sentinelWorkspace'
        }
      ]
    }
    dataFlows: [
      {
        streams: [ 'Custom-Custom_ThreatIntel_CL' ]
        destinations: [ 'sentinelWorkspace' ]
        outputStream: 'Custom-Custom_ThreatIntel_CL'
      }
    ]
  }
}

output tiTableName string = tiTable.name
output tiDcrId string = tiDcr.id
