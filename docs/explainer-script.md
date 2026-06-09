# PCI DSS IaC Linter — 60-Second Explainer Script

## Short Description

PCI DSS IaC Linter is a compliance-aware cloud security tool that scans Terraform AWS resources, maps them to PCI DSS control areas, and flags selected risky configurations before deployment.

## 60-Second Video Script

**Hook — 0:00–0:08**

> Compliance problems often start as engineering decisions: an unencrypted database, weak backups, or an admin port exposed to the internet.

**Problem — 0:08–0:20**

> In cloud environments, those decisions are usually written in infrastructure-as-code. If security review happens too late, the risky configuration may already be deployed.

**Solution — 0:20–0:38**

> I built PCI DSS IaC Linter to show how compliance checks can move earlier. It parses Terraform, maps AWS resources to PCI DSS control areas, and flags selected gaps like missing encryption, weak backup retention, or exposed SSH.

**Demo — 0:38–0:50**

> In this example, the linter finds a security group exposing SSH to the internet and maps the finding to an access-control-related PCI DSS control.

**Close — 0:50–1:00**

> This is not a formal PCI assessment. It is a practical secure-SDLC example: connect code to controls, catch risky defaults early, and communicate findings in language engineers and compliance teams can both use.

## Shot List

1. Talking head: “Compliance problems often start as engineering decisions.”
2. Screen recording: show short Terraform example.
3. Terminal: run linter command.
4. Terminal: show compliance gap output.
5. Talking head: explain secure-SDLC and compliance value.

## Demo Command

```bash
python -m src.cli path/to/terraform --show-controls
```

## LinkedIn Caption

Compliance is easier to handle when it is connected to code.

I built a small PCI DSS IaC Linter that scans Terraform AWS resources, maps them to PCI DSS control areas, and flags selected cloud-security gaps before deployment.

The point is not “automated compliance.” The point is better secure-SDLC feedback: catch risky defaults early and explain why they matter.
