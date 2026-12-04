#!/usr/bin/env python3
"""
Cost estimator for sentinel-defender-lab scenarios.

Estimates monthly Azure costs based on expected log volumes for each
lab scenario. Uses publicly documented Azure Monitor pricing tiers.

All prices are estimates for general guidance. Actual costs depend on
region, commitment tier, and data volume. Check Azure pricing calculator
for current rates.

Usage:
    python scripts/cost_estimator.py
    python scripts/cost_estimator.py --daily-gb 5
    python scripts/cost_estimator.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any


# Pay-as-you-go pricing (USD) as of late 2024 -- East US region
INGESTION_COST_PER_GB = 2.76
RETENTION_COST_PER_GB_MONTH = 0.10  # beyond 90 days
SENTINEL_COST_PER_GB = 2.46

SCENARIOS: list[dict[str, Any]] = [
    {
        "name": "Core Sentinel + Windows Security Events",
        "description": "Base lab: workspace, Sentinel, Windows Security Events DCR",
        "template": "infra/main.bicep",
        "daily_gb_estimate": 0.5,
        "log_sources": ["SecurityEvent"],
        "notes": "Minimal footprint. Good for learning KQL and analytics rules.",
    },
    {
        "name": "Sysmon Deep Telemetry",
        "description": "Process creation, network, file, registry events via Sysmon",
        "template": "infra/main.bicep (Sysmon DCR)",
        "daily_gb_estimate": 2.0,
        "log_sources": ["WindowsEvent (Sysmon)"],
        "notes": "High-fidelity process telemetry. Volume depends on endpoint activity.",
    },
    {
        "name": "Linux Syslog Collection",
        "description": "CEF/Syslog forwarding from Linux VMs",
        "template": "infra/modules/linux-syslog-collector.bicep",
        "daily_gb_estimate": 1.0,
        "log_sources": ["Syslog"],
        "notes": "Volume depends on number of forwarding devices and severity filter.",
    },
    {
        "name": "Entra ID Diagnostics",
        "description": "Sign-in logs, audit logs, non-interactive auth",
        "template": "infra/modules/azure-ad-diagnostics.bicep",
        "daily_gb_estimate": 0.3,
        "log_sources": ["SigninLogs", "AuditLogs"],
        "notes": "Low volume for lab tenants. Production tenants can be 5-20 GB/day.",
    },
    {
        "name": "Threat Intelligence Upload",
        "description": "Custom TI table for IOC matching",
        "template": "infra/modules/threat-intel-connector.bicep",
        "daily_gb_estimate": 0.1,
        "log_sources": ["Custom_ThreatIntel_CL"],
        "notes": "Minimal ingestion. Cost is mostly from TI matching analytics rules.",
    },
    {
        "name": "Full Lab (all scenarios)",
        "description": "All data sources enabled simultaneously",
        "template": "All templates",
        "daily_gb_estimate": 4.0,
        "log_sources": ["SecurityEvent", "WindowsEvent", "Syslog", "SigninLogs", "AuditLogs", "Custom_ThreatIntel_CL"],
        "notes": "Maximum telemetry. Best for comprehensive detection testing.",
    },
]


def estimate_monthly_cost(daily_gb: float) -> dict[str, float]:
    """Calculate monthly cost breakdown for given daily volume."""
    monthly_gb = daily_gb * 30
    ingestion = monthly_gb * INGESTION_COST_PER_GB
    sentinel = monthly_gb * SENTINEL_COST_PER_GB
    total = ingestion + sentinel
    return {
        "daily_gb": round(daily_gb, 2),
        "monthly_gb": round(monthly_gb, 1),
        "ingestion_usd": round(ingestion, 2),
        "sentinel_usd": round(sentinel, 2),
        "total_usd": round(total, 2),
    }


def format_text(scenarios: list[dict[str, Any]], scale: float) -> str:
    """Format cost estimates as a text table."""
    lines = [
        "Sentinel Defender Lab -- Cost Estimates",
        f"{'=' * 70}",
        f"Pricing: Azure Monitor ${INGESTION_COST_PER_GB}/GB ingestion + "
        f"Sentinel ${SENTINEL_COST_PER_GB}/GB (pay-as-you-go, East US)",
        f"Scale factor: {scale}x\n",
    ]

    for s in scenarios:
        daily = s["daily_gb_estimate"] * scale
        cost = estimate_monthly_cost(daily)
        lines.append(f"  {s['name']}")
        lines.append(f"    {s['description']}")
        lines.append(f"    Template: {s['template']}")
        lines.append(f"    Est. volume: {cost['daily_gb']} GB/day ({cost['monthly_gb']} GB/month)")
        lines.append(f"    Est. cost:   ${cost['total_usd']:.2f}/month "
                     f"(ingestion: ${cost['ingestion_usd']:.2f} + sentinel: ${cost['sentinel_usd']:.2f})")
        lines.append(f"    Note: {s['notes']}")
        lines.append("")

    total_daily = sum(s["daily_gb_estimate"] for s in scenarios[:-1]) * scale
    total_cost = estimate_monthly_cost(total_daily)
    lines.append(f"  Combined total: ~${total_cost['total_usd']:.2f}/month "
                 f"({total_cost['monthly_gb']} GB/month)")
    lines.append(f"\n  Tip: Use commitment tiers (100 GB/day+) for 30-50% savings at scale.")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Estimate Azure costs for sentinel-defender-lab scenarios",
        epilog=(
            "examples:\n"
            "  python scripts/cost_estimator.py\n"
            "  python scripts/cost_estimator.py --scale 3\n"
            "  python scripts/cost_estimator.py --output-format json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--scale", type=float, default=1.0,
        help="Multiply default volumes by this factor (default: 1.0)",
    )
    parser.add_argument(
        "--output-format", choices=["text", "json"], default="text",
    )
    args = parser.parse_args()

    if args.output_format == "json":
        output = []
        for s in SCENARIOS:
            daily = s["daily_gb_estimate"] * args.scale
            cost = estimate_monthly_cost(daily)
            output.append({
                "name": s["name"],
                "template": s["template"],
                "log_sources": s["log_sources"],
                **cost,
            })
        print(json.dumps(output, indent=2))
    else:
        print(format_text(SCENARIOS, args.scale))

    return 0


if __name__ == "__main__":
    sys.exit(main())
