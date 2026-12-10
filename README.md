# Agent Permission Translator

A small, dependency-free Python CLI that translates declared application or AI-agent
permissions into plain-English capabilities and indicative risk levels.

Built as a practical demonstration of permission transparency and AI governance.

## What it does

- Converts known permission strings into human-readable capabilities.
- Assigns indicative risk levels: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- Explains why each recognised permission may matter.
- Flags unknown permissions for manual review instead of guessing.
- Produces a machine-readable JSON report.
- Removes duplicate permission entries from the report.

## Requirements

- Python 3.10 or newer
- No third-party packages

## Quick start

Clone the repository, then run:

```bash
python permission_check.py sample_permissions.json
```

Write the report to a file:

```bash
python permission_check.py sample_permissions.json --output report.json
```

## Input format

Create a JSON file with a subject and a list of permission strings:

```json
{
  "subject": "Finance Assistant Agent",
  "permissions": [
    "files.read",
    "email.send",
    "payments.execute"
  ]
}
```

## Example interpretation

| Permission | Plain-English capability | Indicative risk |
|---|---|---|
| `files.read` | Read files and their contents | LOW |
| `email.send` | Send emails | HIGH |
| `payments.execute` | Initiate or execute payments | CRITICAL |
| `provider.custom_scope` | Not mapped — manual review required | UNKNOWN |

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Important limitations

This is a static first-pass checker, not an authorisation enforcement engine.

It analyses permission strings supplied in the input file. It does **not** connect to
an identity provider, inspect OAuth tokens, resolve inherited roles, confirm effective
access, or observe runtime behaviour. Permission names and risk depend on the provider
and application context. A permission string may not represent the full access actually
available to an agent.

Do not use this prototype as the sole basis for approving access to production systems
or financial transactions.

## Extending the catalogue

Add provider- or application-specific permission names to `PERMISSION_CATALOGUE` in
`permission_check.py`. Validate each mapping against the provider's official
documentation before relying on its interpretation.

## Project direction

Potential next steps include:
1. Provider-specific scope adapters (for example, OAuth scopes).
2. Mapping capabilities to business actions and data sensitivity.
3. Context-aware risk scoring and policy thresholds.
4. Human approval requirements for consequential actions.
5. Audit-ready decision records.

## Licence

MIT — see [LICENSE](LICENSE).
