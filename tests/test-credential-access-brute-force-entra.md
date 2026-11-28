# Test Card: Brute Force Attack Against Entra ID Account

**Rule:** credential-access-brute-force-entra.yaml
**MITRE ATT&CK:** T1110.001 - Brute Force: Password Guessing
**Severity:** Medium

## Objective

Validate that the rule detects multiple failed sign-in attempts from a single IP followed by a successful authentication.

## Prerequisites

- Microsoft Entra ID P1/P2 licence (included in M365 E5 developer tenant)
- SigninLogs flowing to the Sentinel workspace
- A test user account with a known password
- A second device or VPN to simulate a different source IP (optional)

## Test Steps

1. From a test machine, attempt to sign in to `https://portal.azure.com` with the test account using 10 or more incorrect passwords. Use a browser in private/incognito mode to avoid cached credentials.

2. Wait 1-2 minutes, then sign in with the correct password from the same machine (same IP).

**Alternative (Atomic Red Team):**

There is no direct Atomic Red Team test for Entra ID brute force. Use the manual steps above, or script it with the Microsoft Graph API:

```powershell
$uri = "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token"
$body = @{
    client_id  = "<app-id>"
    scope      = "https://graph.microsoft.com/.default"
    grant_type = "password"
    username   = "testuser@yourtenant.onmicrosoft.com"
    password   = "WrongPassword"
}
# Repeat 12 times with wrong password, then once with correct password
for ($i = 1; $i -le 12; $i++) {
    try { Invoke-RestMethod -Uri $uri -Method Post -Body $body } catch {}
}
$body.password = "CorrectPassword"
Invoke-RestMethod -Uri $uri -Method Post -Body $body
```

## Expected Result

- An alert fires within 1 hour (query frequency) with:
  - The source IP address
  - The user principal name that was successfully compromised
  - A failure count of 10 or more
  - The application used for sign-in

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Brute force success from [IP] as [UPN]".
3. Open the incident and verify:
   - The entity graph shows the Account and IP entities.
   - The timeline shows the failed sign-in events preceding the success.
4. Run the rule query manually in **Logs** to confirm the events are present.

## Cleanup

No cleanup required. The failed sign-in events are informational only.
