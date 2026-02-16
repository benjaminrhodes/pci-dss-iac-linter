"""Compliance gap detection."""

from dataclasses import dataclass
from typing import List


@dataclass
class ComplianceGap:
    """Represents a compliance gap."""

    resource_type: str
    resource_name: str
    control_id: str
    description: str
    severity: str = "high"


class ComplianceChecker:
    """Check resources for PCI DSS compliance gaps."""

    def __init__(self):
        self.rules = self._build_rules()

    def _build_rules(self) -> List[dict]:
        """Build compliance rules."""
        return [
            {
                "resource": "aws_s3_bucket",
                "attribute": "server_side_encryption_configuration",
                "required": True,
                "control": "3.4",
                "description": "S3 bucket must have server-side encryption enabled",
            },
            {
                "resource": "aws_s3_bucket",
                "attribute": "versioning",
                "required": True,
                "control": "10.3",
                "description": "S3 bucket should have versioning enabled",
            },
            {
                "resource": "aws_db_instance",
                "attribute": "storage_encrypted",
                "expected": True,
                "control": "3.4",
                "description": "RDS instance must have storage encryption enabled",
            },
            {
                "resource": "aws_db_instance",
                "attribute": "backup_retention_period",
                "min_value": 7,
                "control": "10.1",
                "description": "RDS backup retention should be at least 7 days",
            },
            {
                "resource": "aws_security_group",
                "attribute": "ingress",
                "check_open_ssh": True,
                "control": "8.3",
                "description": "Security group has SSH (port 22) open to 0.0.0.0/0",
                "severity": "critical",
            },
            {
                "resource": "aws_security_group",
                "attribute": "ingress",
                "check_open_rdp": True,
                "control": "8.3",
                "description": "Security group has RDP (port 3389) open to 0.0.0.0/0",
                "severity": "critical",
            },
            {
                "resource": "aws_instance",
                "attribute": "metadata_options",
                "check_http_token": True,
                "control": "8.3",
                "description": "EC2 instance should require IMDSv2 (http_tokens required)",
            },
        ]

    def check_resource(self, resource) -> List[ComplianceGap]:
        """Check a single resource for compliance gaps."""
        gaps = []
        resource_type = resource.type

        for rule in self.rules:
            if rule["resource"] != resource_type:
                continue

            gap = self._check_rule(resource, rule)
            if gap:
                gaps.append(gap)

        return gaps

    def _check_rule(self, resource, rule: dict) -> ComplianceGap:
        """Check a single rule against a resource."""
        attributes = resource.attributes
        attr = rule.get("attribute")

        if "required" in rule and rule["required"]:
            has_attr = attr in attributes and attributes[attr]
            if not has_attr:
                return ComplianceGap(
                    resource_type=resource.type,
                    resource_name=resource.name,
                    control_id=rule["control"],
                    description=rule["description"],
                    severity=rule.get("severity", "high"),
                )

        if "expected" in rule:
            actual = attributes.get(attr)
            if actual != rule["expected"]:
                return ComplianceGap(
                    resource_type=resource.type,
                    resource_name=resource.name,
                    control_id=rule["control"],
                    description=rule["description"],
                    severity=rule.get("severity", "high"),
                )

        if "min_value" in rule:
            actual = attributes.get(attr, 0)
            if isinstance(actual, int) and actual < rule["min_value"]:
                return ComplianceGap(
                    resource_type=resource.type,
                    resource_name=resource.name,
                    control_id=rule["control"],
                    description=rule["description"],
                )

        if rule.get("check_open_ssh") or rule.get("check_open_rdp"):
            ports = []
            cidr = []
            ingress = attributes.get("ingress", [])

            if isinstance(ingress, list):
                for rule_entry in ingress:
                    if isinstance(rule_entry, dict):
                        ports.append((rule_entry.get("from_port"), rule_entry.get("to_port")))
                        cidr.extend(rule_entry.get("cidr_blocks", []))

            port = 22 if rule.get("check_open_ssh") else 3389
            if (port, port) in ports and "0.0.0.0/0" in cidr:
                return ComplianceGap(
                    resource_type=resource.type,
                    resource_name=resource.name,
                    control_id=rule["control"],
                    description=rule["description"],
                    severity=rule.get("severity", "critical"),
                )

        return None

    def check_resources(self, resources: list) -> List[ComplianceGap]:
        """Check multiple resources for compliance gaps."""
        all_gaps = []
        for resource in resources:
            gaps = self.check_resource(resource)
            all_gaps.extend(gaps)
        return all_gaps
