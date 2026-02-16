"""PCI DSS control mapper."""

from typing import List
from dataclasses import dataclass


PCI_CONTROLS = {
    "3.4": "Render cardholder data unreadable anywhere it is stored",
    "3.5": "Document and implement procedures to protect keys used to secure cardholder data",
    "3.6": "Key management processes",
    "7.1": "Limit access to system components and cardholder data to only those individuals whose job requires such access",
    "7.2": "Establish a formal access control program",
    "8.1": "Identify and authenticate access to all users",
    "8.2": "Authenticate all access to system components",
    "8.3": "Implement strong authentication mechanisms",
    "10.1": "Implement audit trails to link all access to system components",
    "10.2": "Implement automated audit trails for all system components",
    "10.3": "Protect audit trail files from unauthorized modifications",
}


RESOURCE_CONTROL_MAPPING = {
    "aws_s3_bucket": ["3.4", "10.3"],
    "aws_db_instance": ["3.4", "10.1"],
    "aws_rds_cluster": ["3.4", "10.1"],
    "aws_instance": ["10.1"],
    "aws_security_group": ["7.1", "8.1"],
    "aws_iam_policy": ["7.1", "7.2", "8.1"],
    "aws_iam_role": ["7.1", "7.2", "8.1"],
    "aws_iam_user": ["7.1", "8.1", "8.2"],
    "aws_vpc": ["7.1"],
    "aws_subnet": ["7.1"],
    "aws_lb": ["10.1"],
    "aws_elb": ["10.1"],
    "aws_cloudtrail": ["10.1", "10.2", "10.3"],
    "aws_kms_key": ["3.5", "3.6"],
    "aws_kms_alias": ["3.5", "3.6"],
    "aws_sqs_queue": ["10.1"],
    "aws_sns_topic": ["10.1"],
}


@dataclass
class Control:
    """Represents a PCI DSS control."""

    id: str
    description: str


class PCIDSSMapper:
    """Map Terraform resources to PCI DSS controls."""

    def __init__(self):
        self.controls = PCI_CONTROLS
        self.mapping = RESOURCE_CONTROL_MAPPING

    def map_resource(self, resource) -> List[str]:
        """Map a resource to PCI DSS controls."""
        resource_type = resource.type

        if resource_type in self.mapping:
            return self.mapping[resource_type]

        if resource_type.startswith("aws_"):
            base_type = (
                resource_type.split("_", 1)[1] if "_" in resource_type[4:] else resource_type[4:]
            )
            for key in self.mapping:
                if base_type in key:
                    return self.mapping[key]

        return []

    def get_all_controls(self) -> List[str]:
        """Get all available PCI DSS controls."""
        return list(self.controls.keys())

    def get_control_description(self, control_id: str) -> str:
        """Get description for a control."""
        return self.controls.get(control_id, "")
