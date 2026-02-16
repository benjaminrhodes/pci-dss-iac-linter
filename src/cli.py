"""CLI interface."""

import sys
import argparse
from pathlib import Path

from src.parser import TerraformParser
from src.mapper import PCIDSSMapper
from src.compliance import ComplianceChecker


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description="PCI DSS IaC Linter - Map IaC to PCI DSS requirements"
    )
    parser.add_argument(
        "path",
        help="Path to Terraform file or directory",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show verbose output",
    )
    parser.add_argument(
        "--show-controls",
        action="store_true",
        help="Show mapped PCI DSS controls",
    )

    args = parser.parse_args()

    path = Path(args.path)

    if not path.exists():
        print(f"Error: Path does not exist: {path}")
        return 2

    tf_parser = TerraformParser()

    if path.is_file():
        resources = tf_parser.parse(str(path))
    elif path.is_dir():
        resources = tf_parser.parse_directory(str(path))
    else:
        print(f"Error: Invalid path: {path}")
        return 2

    if not resources:
        print("No Terraform resources found.")
        return 0

    print(f"Found {len(resources)} resource(s)")

    mapper = PCIDSSMapper()
    checker = ComplianceChecker()

    all_gaps = []

    for resource in resources:
        controls = mapper.map_resource(resource)

        if args.show_controls and controls:
            print(f"\n{resource.type}.{resource.name}:")
            for control in controls:
                desc = mapper.get_control_description(control)
                print(f"  - {control}: {desc}")

        gaps = checker.check_resource(resource)
        all_gaps.extend(gaps)

    if all_gaps:
        print(f"\n{'=' * 60}")
        print(f"COMPLIANCE GAPS FOUND: {len(all_gaps)}")
        print(f"{'=' * 60}")

        for gap in all_gaps:
            print(f"\n[{gap.severity.upper()}] {gap.resource_type}.{gap.resource_name}")
            print(f"  Control: {gap.control_id}")
            print(f"  Issue: {gap.description}")

        print(f"\nTotal gaps: {len(all_gaps)}")
        return 1

    print("\nNo compliance gaps found. Resources appear compliant.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
