// Linux Syslog Collection Lab Scenario
// Deploys a DCR for collecting syslog data from Linux VMs via AMA
// Use case: CEF/Syslog forwarding from firewalls and network devices

targetScope = 'resourceGroup'

@description('Azure region for the resources.')
param location string = resourceGroup().location

@description('Log Analytics workspace resource ID.')
param workspaceId string

@description('Syslog facilities to collect.')
param facilities array = [
  'auth'
  'authpriv'
  'daemon'
  'kern'
  'syslog'
  'local0'
  'local1'
]

@description('Minimum syslog severity level.')
@allowed([
  'Debug'
  'Informational'
  'Notice'
  'Warning'
  'Error'
  'Critical'
  'Alert'
  'Emergency'
])
param minSeverity string = 'Notice'

param tags object = {
  project: 'sentinel-defender-lab'
  scenario: 'linux-syslog'
  environment: 'lab'
}

var facilityConfigs = [for facility in facilities: {
  name: 'syslog-${facility}'
  streams: [ 'Microsoft-Syslog' ]
  facilityNames: [ facility ]
  logLevels: [ minSeverity ]
}]

resource syslogDcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'dcr-linux-syslog'
  location: location
  tags: tags
  properties: {
    dataSources: {
      syslog: facilityConfigs
    }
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
        streams: [ 'Microsoft-Syslog' ]
        destinations: [ 'sentinelWorkspace' ]
      }
    ]
  }
}

output dcrId string = syslogDcr.id
output dcrName string = syslogDcr.name
