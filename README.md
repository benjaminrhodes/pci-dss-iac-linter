# PCI DSS IaC Linter

Map Terraform AWS resources to PCI DSS controls and flag common compliance gaps.

This project demonstrates compliance-aware cloud security automation: parse infrastructure-as-code, identify resources that affect cardholder-data environments, map them to PCI DSS control areas, and highlight risky configuration patterns.

## Why This Matters

Public companies and regulated environments need evidence that security controls are designed, implemented, and reviewed before infrastructure reaches production. IaC review is one practical place to shift compliance and cloud-security checks left.

## Security Signals

- **Domain:** Cloud security, compliance automation, secure SDLC
- **Risk:** Unencrypted storage, weak access boundaries, insufficient auditability, exposed administration ports
- **Framework mapping:** PCI DSS controls 3.x, 7.x, 8.x, and 10.x; NIST CSF Identify/Protect/Detect
- **Portfolio signal:** I can connect cloud configuration findings to business-facing compliance requirements

## Features

- Parses Terraform `.tf` files and directories.
- Maps AWS resources to PCI DSS control IDs.
- Flags selected compliance gaps, including:
  - S3 buckets without server-side encryption
  - S3 buckets without versioning
  - RDS instances without storage encryption
  - RDS backup retention below 7 days
  - Security groups exposing SSH or RDP to `0.0.0.0/0`
  - EC2 instances that do not require IMDSv2
- Provides CLI output suitable for review in CI or local development.
- Includes unit tests for parsing, mapping, compliance checks, and CLI behavior.

## Quickstart

```bash
git clone https://github.com/benjaminrhodes/pci-dss-iac-linter.git
cd pci-dss-iac-linter
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

Scan a Terraform file or directory:

```bash
python -m src.cli path/to/main.tf --show-controls
python -m src.cli path/to/terraform-directory
```

Example intentionally risky Terraform:

```hcl
resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "cardholder_db" {
  storage_encrypted       = false
  backup_retention_period = 1
}
```

Example output:

```text
Found 2 resource(s)

============================================================
COMPLIANCE GAPS FOUND: 3
============================================================

[CRITICAL] aws_security_group.admin
  Control: 8.3
  Issue: Security group has SSH (port 22) open to 0.0.0.0/0

[HIGH] aws_db_instance.cardholder_db
  Control: 3.4
  Issue: RDS instance must have storage encryption enabled
```

## Use Cases and Explainer

- [Example use cases](docs/use-cases.md): pre-deployment cloud review, compliance evidence, and secure-SDLC training.
- [60-second explainer script](docs/explainer-script.md): a ready-to-record script, shot list, and LinkedIn caption.

## Testing

```bash
pytest tests/ -v
ruff check .
```

## Compliance Caveat

This tool is a portfolio-grade control-mapping demo, not a formal PCI DSS assessment. PCI DSS compliance requires validated scope, compensating-control review, evidence collection, policies, procedures, and qualified assessor judgment. This tool is useful for early risk discovery and developer feedback.

## Limitations

- Terraform parsing is intentionally lightweight and does not evaluate full HCL expressions, modules, variables, or provider state.
- The rule set covers selected high-signal examples, not the full PCI DSS standard.
- Findings should be reviewed by a qualified security/compliance professional before business decisions are made.

## Roadmap

- Add structured JSON/SARIF output for CI annotations.
- Add module-aware Terraform parsing.
- Expand PCI DSS v4.0.1 mapping and control metadata.
- Add remediation guidance per finding.

## Security

See [SECURITY.md](SECURITY.md). Use synthetic Terraform examples only.

## License

MIT
