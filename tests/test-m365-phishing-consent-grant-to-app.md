# Test Card: Illicit OAuth Consent Grant to Application

**Rule:** m365-phishing-consent-grant-to-app.yaml
**MITRE ATT&CK:** T1528 - Steal Application Access Token, T1566.002 - Phishing: Spearphishing Link
**Severity:** High

## Objective

Validate that the rule detects when a user grants OAuth consent to an application with high-risk permissions.

## Prerequisites

- Microsoft Entra ID P1/P2 with AuditLogs flowing to Sentinel
- An Entra ID tenant where user consent is allowed (not blocked by admin consent policy)
- Ability to register a test application

## Test Steps

**Manual Steps (Application Registration):**

1. In the Azure Portal, navigate to **Microsoft Entra ID > App registrations > New registration**.

2. Register a test application:
   - Name: "TestConsentApp"
   - Supported account types: "Accounts in this organisational directory only"
   - Redirect URI: `https://localhost` (Web)

3. Under **API permissions**, add:
   - Microsoft Graph > Delegated > `Mail.ReadWrite`
   - Microsoft Graph > Delegated > `Files.ReadWrite.All`

4. Sign in as a test user and navigate to:
   ```
   https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/authorize?
   client_id=<app-client-id>&
   response_type=code&
   redirect_uri=https://localhost&
   scope=Mail.ReadWrite Files.ReadWrite.All&
   response_mode=query
   ```

5. Click **Accept** to grant consent when prompted.

## Expected Result

- An alert fires within 1 hour with:
  - The user who granted consent
  - The application name ("TestConsentApp")
  - The application ID
  - The high-risk scopes granted (Mail.ReadWrite, Files.ReadWrite.All)

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "High-risk OAuth consent granted by [user] to TestConsentApp".
3. Open the incident and verify:
   - The Account entity maps to the consenting user.
   - The CloudApplication entity maps to the test app.
   - Custom details list the high-risk permissions.
4. In Logs, query AuditLogs for `OperationName == "Consent to application"` to confirm the event.

## Cleanup

1. In Entra ID, revoke the app's permissions:
   - **Enterprise applications > TestConsentApp > Permissions > Review permissions > Revoke**.

2. Delete the app registration:
   - **App registrations > TestConsentApp > Delete**.
