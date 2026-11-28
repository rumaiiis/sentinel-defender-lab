# Workbooks

## Sentinel Detection Coverage Workbook

**File:** `sentinel-detection-coverage.json`

A Sentinel workbook that provides operational visibility into the detection lab.

### Sections

| Section | Description |
|---------|-------------|
| Alert Summary | Tile counts for total, high, medium, low, and informational alerts |
| Alert Trend Over Time | Area chart showing alert volume by severity per hour |
| MITRE ATT&CK Tactic Coverage | Bar chart of alerts grouped by ATT&CK tactic |
| Detection Coverage Matrix | Table mapping tactics, techniques, and rules with alert counts |
| Top Alerting Rules | Top 20 rules ranked by alert volume |
| Incident Summary | Incidents grouped by severity with open/closed counts and mean closure time |
| Data Ingestion Health | Record counts and last-seen timestamps per log table |

### Import Instructions

1. In the Azure Portal, navigate to **Microsoft Sentinel > Workbooks > Add workbook**.
2. Click **Edit** then **Advanced Editor** (the `</>` icon).
3. Paste the contents of `sentinel-detection-coverage.json`.
4. Click **Apply** then **Save**.
5. Set the workspace to your Sentinel-connected Log Analytics workspace.

### Parameters

- **Time Range**: Adjustable (1 day, 3 days, 7 days, 30 days).
- **Severity**: Multi-select filter to focus on specific alert severities.
