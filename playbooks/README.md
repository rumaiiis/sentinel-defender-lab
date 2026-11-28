# Playbooks

## Enrich High-Severity Incident and Notify

**File:** `enrich-and-notify.json`

An ARM template that deploys a Logic App playbook for Microsoft Sentinel. When a high-severity incident is created, the playbook:

1. **Extracts entities** (IP addresses and accounts) from the incident.
2. **Enriches IP addresses** with geolocation data via the ipapi.co API.
3. **Adds an incident comment** with the enrichment summary.
4. **Posts a notification** to a Microsoft Teams channel with incident details and a direct link.
5. **Updates incident status** to Active and applies "enriched" and "notified" labels.

### Architecture

```
Sentinel Incident (High Severity)
        |
        v
  Logic App Trigger
        |
        v
  Extract Entities (IPs, Accounts)
        |
        v
  Enrich IPs (ipapi.co geolocation)
        |
        v
  Add Incident Comment
        |
        v
  Post Teams Notification
        |
        v
  Update Incident to Active
```

### Prerequisites

- Microsoft Sentinel workspace with automation enabled.
- A Microsoft Teams team and channel for SOC notifications.
- The Logic App's managed identity must be granted the **Microsoft Sentinel Responder** role on the resource group.

### Deployment

```bash
az deployment group create \
  --resource-group sentinel-lab-rg \
  --template-file playbooks/enrich-and-notify.json \
  --parameters \
    PlaybookName=Sentinel-Enrich-Notify \
    TeamsTeamId="<YOUR-TEAMS-TEAM-ID>" \
    TeamsChannelId="<YOUR-TEAMS-CHANNEL-ID>" \
    SentinelWorkspaceId="<YOUR-WORKSPACE-RESOURCE-ID>"
```

### Post-Deployment Steps

1. **Authorise the Teams connection**: In the Azure Portal, navigate to the Logic App, open **API connections**, and authorise the Teams connection with a user account that has access to the target channel.

2. **Assign RBAC role**: Grant the Logic App's managed identity the Sentinel Responder role:
   ```bash
   PRINCIPAL_ID=$(az logic workflow show \
     --resource-group sentinel-lab-rg \
     --name Sentinel-Enrich-Notify \
     --query identity.principalId -o tsv)

   az role assignment create \
     --role "Microsoft Sentinel Responder" \
     --assignee-object-id "$PRINCIPAL_ID" \
     --assignee-principal-type ServicePrincipal \
     --scope "/subscriptions/<SUB-ID>/resourceGroups/sentinel-lab-rg"
   ```

3. **Create automation rule**: In Sentinel, navigate to **Automation > Create > Automation rule**:
   - **Trigger:** When incident is created
   - **Condition:** Severity equals High
   - **Action:** Run playbook > Sentinel-Enrich-Notify

### Customisation

- **Notification channel**: Change the Teams team/channel IDs in the ARM parameters.
- **Enrichment sources**: Replace the ipapi.co HTTP action with VirusTotal, AbuseIPDB, or another threat intelligence API.
- **Severity filter**: Modify the condition in the Logic App to trigger on Medium severity as well.
- **Email notification**: Add a parallel branch with an Office 365 "Send an email" action for email-based alerting.
