# Infrastructure Setup Guide

## Prerequisites

### 1. Free Azure Account

Sign up at [azure.microsoft.com/free](https://azure.microsoft.com/en-gb/free/). The free tier includes:

- USD 200 credit for 30 days
- 12 months of select free services
- Log Analytics: 5 GB ingestion per month (always free)
- Microsoft Sentinel: 10 GB/day free for the first 31 days on a new workspace

### 2. Microsoft 365 Developer Tenant (Optional, for Entra ID and M365 Logs)

1. Join the [Microsoft 365 Developer Program](https://developer.microsoft.com/en-us/microsoft-365/dev-program).
2. Set up an E5 sandbox subscription (renewable 90-day licence).
3. This gives you Entra ID P2 features, Exchange Online, and Defender for Office 365.
4. Link the developer tenant to your Azure subscription under **Azure Active Directory > Manage tenants**.

### 3. Tools

Install the following on your workstation:

| Tool | Purpose | Install |
|------|---------|---------|
| Azure CLI | Deploy infrastructure and manage resources | `winget install Microsoft.AzureCLI` or [docs](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) |
| Bicep CLI | Compile and validate Bicep templates | Bundled with Azure CLI 2.20+ |
| Git | Version control | `winget install Git.Git` |
| PowerShell 7+ | Run optional helper scripts | `winget install Microsoft.PowerShell` |

### 4. Azure CLI Authentication

```bash
az login
az account set --subscription "<YOUR-SUBSCRIPTION-ID>"
```

If using a Microsoft 365 developer tenant, ensure the Azure subscription is associated with that tenant:

```bash
az login --tenant "<YOUR-TENANT-ID>"
```

## Deployment

### Option A: Deploy Script (Recommended)

```bash
cd infra

# With defaults (resource group: sentinel-lab-rg, region: uksouth)
./deploy.sh

# With custom values
./deploy.sh -g my-sentinel-rg -l eastus -n my-sentinel-workspace
```

### Option B: Manual Azure CLI

```bash
# Create resource group
az group create \
  --name sentinel-lab-rg \
  --location uksouth

# Deploy Bicep template
az deployment group create \
  --resource-group sentinel-lab-rg \
  --template-file infra/main.bicep \
  --parameters workspaceName=sentinel-lab-law location=uksouth
```

### Option C: Azure Portal

1. Navigate to **Deploy a custom template** in the Azure Portal.
2. Select **Build your own template in the editor**.
3. Compile the Bicep to ARM JSON first: `az bicep build --file infra/main.bicep`.
4. Upload the generated `main.json` and fill in the parameters.

## What Gets Deployed

| Resource | Type | Purpose |
|----------|------|---------|
| Log Analytics Workspace | `Microsoft.OperationalInsights/workspaces` | Central log store for all security telemetry |
| Microsoft Sentinel | `Microsoft.SecurityInsights/onboardingStates` | SIEM/SOAR layer on top of Log Analytics |
| Windows Security DCR | `Microsoft.Insights/dataCollectionRules` | Collects Windows Security event logs via AMA |
| Sysmon DCR | `Microsoft.Insights/dataCollectionRules` | Collects Sysmon operational logs via AMA |

## Cost Management

- The free Azure tier covers most lab usage.
- Log Analytics charges per GB ingested beyond the free 5 GB/month.
- Sentinel adds a per-GB analytics charge on top of Log Analytics ingestion.
- For a personal lab generating minimal traffic, monthly costs are typically under USD 5.
- Set a budget alert: **Cost Management > Budgets > Add** with a USD 10 threshold.

## Teardown

To remove all lab resources and stop billing:

```bash
az group delete --name sentinel-lab-rg --yes --no-wait
```
