#!/usr/bin/env bash
# deploy.sh - Deploy the Sentinel Detection Lab infrastructure
# Usage: ./deploy.sh [-g RESOURCE_GROUP] [-l LOCATION] [-n WORKSPACE_NAME]
#
# Prerequisites:
#   - Azure CLI installed and authenticated (az login)
#   - Contributor role on the target subscription
#   - Microsoft.SecurityInsights resource provider registered

set -euo pipefail

# ---------------------------------------------------------------------------
# Default values (override with flags or environment variables)
# ---------------------------------------------------------------------------
RESOURCE_GROUP="${RESOURCE_GROUP:-sentinel-lab-rg}"
LOCATION="${LOCATION:-uksouth}"
WORKSPACE_NAME="${WORKSPACE_NAME:-sentinel-lab-law}"

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
while getopts "g:l:n:" opt; do
  case $opt in
    g) RESOURCE_GROUP="$OPTARG" ;;
    l) LOCATION="$OPTARG" ;;
    n) WORKSPACE_NAME="$OPTARG" ;;
    *) echo "Usage: $0 [-g resource_group] [-l location] [-n workspace_name]" && exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "======================================================================"
echo "Sentinel Detection Lab - Infrastructure Deployment"
echo "======================================================================"
echo "Resource Group : $RESOURCE_GROUP"
echo "Location       : $LOCATION"
echo "Workspace      : $WORKSPACE_NAME"
echo "======================================================================"

# ---------------------------------------------------------------------------
# Register required resource providers
# ---------------------------------------------------------------------------
echo "[1/4] Registering resource providers..."
az provider register --namespace Microsoft.OperationalInsights --wait 2>/dev/null || true
az provider register --namespace Microsoft.SecurityInsights --wait 2>/dev/null || true
az provider register --namespace Microsoft.Insights --wait 2>/dev/null || true

# ---------------------------------------------------------------------------
# Create resource group
# ---------------------------------------------------------------------------
echo "[2/4] Creating resource group '$RESOURCE_GROUP' in '$LOCATION'..."
az group create \
  --name "$RESOURCE_GROUP" \
  --location "$LOCATION" \
  --tags project=sentinel-defender-lab environment=lab \
  --output none

# ---------------------------------------------------------------------------
# Deploy Bicep template
# ---------------------------------------------------------------------------
echo "[3/4] Deploying Bicep template..."
az deployment group create \
  --resource-group "$RESOURCE_GROUP" \
  --template-file "$SCRIPT_DIR/main.bicep" \
  --parameters \
    workspaceName="$WORKSPACE_NAME" \
    location="$LOCATION" \
  --name "sentinel-lab-$(date +%Y%m%d-%H%M%S)" \
  --output table

# ---------------------------------------------------------------------------
# Verify deployment
# ---------------------------------------------------------------------------
echo "[4/4] Verifying deployment..."
WORKSPACE_ID=$(az monitor log-analytics workspace show \
  --resource-group "$RESOURCE_GROUP" \
  --workspace-name "$WORKSPACE_NAME" \
  --query id \
  --output tsv)

echo ""
echo "======================================================================"
echo "Deployment complete."
echo "Workspace ID: $WORKSPACE_ID"
echo ""
echo "Next steps:"
echo "  1. Configure data connectors (see /connectors)"
echo "  2. Deploy analytics rules (see /analytics-rules)"
echo "  3. Import the workbook  (see /workbooks)"
echo "  4. Deploy the playbook  (see /playbooks)"
echo "======================================================================"
