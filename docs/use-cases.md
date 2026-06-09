# PCI DSS IaC Linter — Example Use Cases

This project demonstrates compliance-aware cloud security review for Terraform infrastructure-as-code.

## Use Case 1: Catching Cloud Misconfigurations Before Deployment

**Scenario:** A developer opens a pull request that creates AWS resources for a payment-adjacent application.

**Risk:** The Terraform includes unencrypted storage, weak backup settings, or administrative ports exposed to the internet.

**How this tool helps:**

1. The team runs the linter against the Terraform directory.
2. The tool maps resources to PCI DSS control areas.
3. The tool flags selected high-risk configuration gaps before deployment.

**Security outcome:** Moves compliance and cloud-security review earlier in the SDLC.

## Use Case 2: Security Review Evidence for Regulated Environments

**Scenario:** A security analyst needs to explain why a Terraform change matters to a compliance or risk audience.

**Risk:** Raw IaC findings can be too technical for business stakeholders.

**How this tool helps:**

- Connects AWS resources to PCI DSS control IDs.
- Produces readable findings with severity and affected resource names.
- Helps translate technical gaps into compliance-relevant risk.

**Security outcome:** Makes cloud security findings easier to communicate and prioritize.

## Use Case 3: Secure-SDLC Training Example

**Scenario:** A team wants a small lab for teaching cloud security and compliance review.

**Risk:** Security training often stays abstract and disconnected from code.

**How this tool helps:**

- Uses Terraform examples that developers recognize.
- Demonstrates how encryption, logging, access control, and backup settings map to control objectives.
- Gives students an immediate pass/fail feedback loop.

**Security outcome:** Turns compliance from paperwork into concrete engineering decisions.

## Demo Command

```bash
python -m src.cli examples/risky-terraform --show-controls
```

If you do not have an examples directory yet, create a synthetic Terraform file with an internet-exposed SSH security group or an unencrypted RDS instance and scan that file.

## What To Say In An Interview

> I built this to show how I connect infrastructure, compliance, and business risk. The tool is intentionally limited, but the pattern is important: parse IaC, map resources to control objectives, flag risky defaults, and communicate findings in language engineers and compliance stakeholders can both understand.
