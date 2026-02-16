"""Terraform parser for .tf files."""

import re
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Dict, Any


@dataclass
class TerraformResource:
    """Represents a Terraform resource."""

    type: str
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)


class TerraformParser:
    """Parse Terraform .tf files."""

    RESOURCE_PATTERN = re.compile(
        r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{(.+?)\n\}', re.MULTILINE | re.DOTALL
    )

    ATTRIBUTE_PATTERN = re.compile(r"^\s*(\w+)\s*=\s*(.+?)$", re.MULTILINE)

    def parse(self, file_path: str) -> List[TerraformResource]:
        """Parse a single Terraform file."""
        path = Path(file_path)
        if not path.exists():
            return []

        content = path.read_text()
        return self._parse_content(content)

    def parse_directory(self, directory: str) -> List[TerraformResource]:
        """Parse all .tf files in a directory."""
        resources = []
        path = Path(directory)

        for tf_file in path.glob("*.tf"):
            resources.extend(self.parse(str(tf_file)))

        return resources

    def _parse_content(self, content: str) -> List[TerraformResource]:
        """Parse Terraform content string."""
        resources = []

        for match in self.RESOURCE_PATTERN.finditer(content):
            resource_type = match.group(1)
            resource_name = match.group(2)
            block_content = match.group(3)

            attributes = self._parse_attributes(block_content)

            resources.append(
                TerraformResource(type=resource_type, name=resource_name, attributes=attributes)
            )

        return resources

    def _parse_attributes(self, block: str) -> Dict[str, Any]:
        """Parse resource attributes including nested blocks."""
        attributes = {}

        nested_blocks = re.findall(r"^\s*(\w+)\s*\{", block, re.MULTILINE)
        for block_name in nested_blocks:
            attributes[block_name] = True

        for match in self.ATTRIBUTE_PATTERN.finditer(block):
            key = match.group(1)
            value = match.group(2).strip()

            attributes[key] = self._parse_value(value)

        return attributes

    def _parse_value(self, value: str) -> Any:
        """Parse a Terraform value."""
        value = value.strip()

        if value.startswith('"') and value.endswith('"'):
            return value[1:-1]

        if value.isdigit():
            return int(value)

        if value.lower() in ("true", "false"):
            return value.lower() == "true"

        if value.startswith("{") or value.startswith("["):
            return value

        return value
