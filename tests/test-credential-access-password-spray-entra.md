# Test Card: Password Spray Attack Against Entra ID

**Rule:** credential-access-password-spray-entra.yaml
**MITRE ATT&CK:** T1110.003 - Brute Force: Password Spraying
**Severity:** High

## Objective

Validate that the rule detects a single IP attempting to authenticate as many different accounts with common passwords.

## Prerequisites

- Microsoft Entra ID with SigninLogs flowing to Sentinel
- 10+ test user accounts in the tenant
- A machine or script to generate sign-in attempts

## Test Steps

**Manual Steps:**

1. From a single machine, attempt to sign in to `https://portal.azure.com` as 12 different user accounts, each with the same incorrect password (e.g., "Spring2024!").

2. Use a private browser session for each attempt to avoid token caching.

**Scripted approach:**

```powershell
$tenantId = "<your-tenant-id>"
$uri = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token"
$users = @(
    "user1@yourtenant.onmicrosoft.com",
    "user2@yourtenant.onmicrosoft.com",
    "user3@yourtenant.onmicrosoft.com",
    "user4@yourtenant.onmicrosoft.com",
    "user5@yourtenant.onmicrosoft.com",
    "user6@yourtenant.onmicrosoft.com",
    "user7@yourtenant.onmicrosoft.com",
    "user8@yourtenant.onmicrosoft.com",
    "user9@yourtenant.onmicrosoft.com",
    "user10@yourtenant.onmicrosoft.com",
    "user11@yourtenant.onmicrosoft.com",
    "user12@yourtenant.onmicrosoft.com"
)

foreach ($user in $users) {
    $body = @{
        client_id  = "<app-id>"
        scope      = "https://graph.microsoft.com/.default"
        grant_type = "password"
        username   = $user
        password   = "WrongPassword123!"
    }
    try { Invoke-RestMethod -Uri $uri -Method Post -Body $body } catch {}
    Start-Sleep -Seconds 2
}
```

## Expected Result

- An alert fires within 30 minutes (query frequency) with:
  - The attacking IP address
  - The count of unique targeted accounts (12+)
  - The list of targeted user principal names
  - The time window of the spray

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Password spray detected from [IP]".
3. Open the incident and verify:
   - The IP entity is mapped correctly.
   - The custom detail shows the list of targeted accounts.
   - The unique account count exceeds the threshold (10).

## Cleanup

No cleanup required. Failed sign-in events are informational. If smart lockout has been triggered, accounts will unlock automatically after the lockout duration.
