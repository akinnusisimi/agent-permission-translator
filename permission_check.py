#!/usr/bin/env python3
"""Translate declared application/agent permissions into plain-English capabilities.

This is a static first-pass checker: it does not connect to apps, verify effective
permissions, or execute tools. Unknown permissions are reported, never guessed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

# Extend this catalogue as you encounter provider-specific permission names.
PERMISSION_CATALOGUE: dict[str, dict[str, str]] = {
    "files.read": {
        "capability": "Read files and their contents",
        "risk": "LOW",
        "reason": "Can access information stored in files.",
    },
    "files.write": {
        "capability": "Create or modify files",
        "risk": "MEDIUM",
        "reason": "Can change or create stored information.",
    },
    "files.delete": {
        "capability": "Delete files",
        "risk": "HIGH",
        "reason": "Can permanently remove information.",
    },
    "email.read": {
        "capability": "Read email messages",
        "risk": "MEDIUM",
        "reason": "May expose confidential or personal communications.",
    },
    "email.send": {
        "capability": "Send emails",
        "risk": "HIGH",
        "reason": "Can communicate externally and potentially impersonate the user.",
    },
    "calendar.read": {
        "capability": "Read calendar events",
        "risk": "LOW",
        "reason": "Can access schedule and meeting information.",
    },
    "calendar.write": {
        "capability": "Create or change calendar events",
        "risk": "MEDIUM",
        "reason": "Can alter schedules or meeting invitations.",
    },
    "contacts.read": {
        "capability": "Read contact details",
        "risk": "MEDIUM",
        "reason": "Can access personal or business contact information.",
    },
    "users.read": {
        "capability": "Read user or account information",
        "risk": "MEDIUM",
        "reason": "Can access information about users or accounts.",
    },
    "database.read": {
        "capability": "Read database records",
        "risk": "HIGH",
        "reason": "May expose sensitive, regulated, or commercially confidential data.",
    },
    "database.write": {
        "capability": "Create or modify database records",
        "risk": "HIGH",
        "reason": "Can alter business records or application data.",
    },
    "payments.read": {
        "capability": "View payment or transaction information",
        "risk": "HIGH",
        "reason": "May expose financial and transaction data.",
    },
    "payments.execute": {
        "capability": "Initiate or execute payments",
        "risk": "CRITICAL",
        "reason": "Can cause direct financial impact.",
    },
    "admin.full_access": {
        "capability": "Perform unrestricted administrative actions",
        "risk": "CRITICAL",
        "reason": "Broad administrative access can affect users, settings, data, and security controls.",
    },
    "shell.execute": {
        "capability": "Execute shell commands",
        "risk": "CRITICAL",
        "reason": "Can run commands in the environment and may enable broad system changes.",
    },
    "network.outbound": {
        "capability": "Make outbound network connections",
        "risk": "MEDIUM",
        "reason": "Can transmit data to external destinations.",
    },
    "secrets.read": {
        "capability": "Read secrets such as API keys or credentials",
        "risk": "CRITICAL",
        "reason": "Exposes credentials that may grant access to other systems.",
    },
}

RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def normalise_permission(value: str) -> str:
    """Normalise whitespace only; preserve provider-specific scope syntax."""
    return re.sub(r"\s+", "", value.strip()).lower()


def assess_permissions(permissions: list[str], subject: str = "Unnamed agent") -> dict[str, Any]:
    """Return a deterministic report for a list of declared permission strings."""
    if not isinstance(permissions, list):
        raise ValueError("'permissions' must be a JSON array.")
    if not all(isinstance(item, str) and item.strip() for item in permissions):
        raise ValueError("Every permission must be a non-empty string.")

    results = []
    seen = set()
    for raw in permissions:
        permission = normalise_permission(raw)
        if permission in seen:
            continue
        seen.add(permission)

        entry = PERMISSION_CATALOGUE.get(permission)
        if entry:
            results.append({
                "permission": raw,
                "capability": entry["capability"],
                "risk": entry["risk"],
                "reason": entry["reason"],
                "recognised": True,
            })
        else:
            results.append({
                "permission": raw,
                "capability": "Not mapped — manual review required",
                "risk": "UNKNOWN",
                "reason": "This permission is not in the local catalogue. Its meaning and effective access must be verified with the provider.",
                "recognised": False,
            })

    highest = max(
        (item["risk"] for item in results if item["risk"] in RISK_ORDER),
        key=lambda risk: RISK_ORDER[risk],
        default="NONE",
    )
    return {
        "subject": subject,
        "summary": {
            "permissions_reviewed": len(results),
            "unrecognised_permissions": sum(not item["recognised"] for item in results),
            "highest_known_risk": highest,
            "review_required": any(
                item["risk"] in {"HIGH", "CRITICAL", "UNKNOWN"} for item in results
            ),
        },
        "capabilities": results,
        "limitations": [
            "This report analyses declared permission strings only.",
            "It does not verify effective access, inherited roles, token restrictions, or runtime behaviour.",
            "Risk ratings are indicative and should be validated against the application context.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Translate app or AI-agent permissions into plain-English capabilities."
    )
    parser.add_argument("input", type=Path, help="Path to a JSON file containing a permissions array.")
    parser.add_argument("-o", "--output", type=Path, help="Write report to this JSON file instead of stdout.")
    args = parser.parse_args()

    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Input JSON must be an object.")
        report = assess_permissions(
            data.get("permissions"),
            subject=str(data.get("subject", "Unnamed agent")),
        )
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(rendered, end="")
        return 0
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
