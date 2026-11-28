# Test Card: RDP Logon from Previously Unseen Source IP

**Rule:** lateral-movement-rdp-from-unusual-source.yaml
**MITRE ATT&CK:** T1021.001 - Remote Services: Remote Desktop Protocol
**Severity:** Medium

## Objective

Validate that the rule detects RDP logons from source IP addresses not seen in the 14-day baseline.

## Prerequisites

- Windows endpoint with RDP enabled and SecurityEvent logs flowing to Sentinel
- A second machine on a different subnet or IP to act as the "unusual" source
- Event ID 4624 auditing enabled

## Test Steps

1. Identify a machine that has never connected to the target via RDP (or use a VPN/different network to get a new source IP).

2. Connect via Remote Desktop:
   ```
   mstsc /v:TARGET-HOSTNAME
   ```

3. Authenticate with valid credentials and establish the RDP session.

4. Disconnect after a few seconds.

**Note:** In a fresh lab environment (less than 14 days old), every RDP connection will trigger this rule because there is no baseline. This is expected.

## Expected Result

- An alert fires within 1 hour with:
  - The target hostname
  - The account that logged on via RDP
  - The source IP address (which is not in the 14-day baseline)
  - The source workstation name

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "RDP logon from new source IP [IP] to [hostname]".
3. Open the incident and verify:
   - Host, Account, and IP entities are all mapped.
   - The source IP is genuinely new (not seen in prior 14 days).
4. Run the rule query manually and confirm the leftanti join correctly excludes baseline IPs.

## Cleanup

No cleanup required. The RDP logon event is informational.
