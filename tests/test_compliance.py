"""Tests for compliance gap detector."""



class TestComplianceChecker:
    """Tests for ComplianceChecker."""

    def test_detect_missing_encryption(self):
        """Test detection of missing S3 encryption."""
        from src.compliance import ComplianceChecker

        checker = ComplianceChecker()
        resource = type(
            "Resource", (), {"type": "aws_s3_bucket", "name": "example", "attributes": {}}
        )()

        gaps = checker.check_resource(resource)

        assert len(gaps) > 0
        assert any("encryption" in g.description.lower() for g in gaps)

    def test_detect_unencrypted_rds(self):
        """Test detection of unencrypted RDS."""
        from src.compliance import ComplianceChecker

        checker = ComplianceChecker()
        resource = type(
            "Resource",
            (),
            {"type": "aws_db_instance", "name": "main", "attributes": {"storage_encrypted": False}},
        )()

        gaps = checker.check_resource(resource)

        assert len(gaps) > 0

    def test_detect_insecure_security_group(self):
        """Test detection of insecure security group (port 22 open)."""
        from src.compliance import ComplianceChecker

        checker = ComplianceChecker()
        resource = type(
            "Resource",
            (),
            {
                "type": "aws_security_group",
                "name": "web",
                "attributes": {
                    "ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]
                },
            },
        )()

        gaps = checker.check_resource(resource)

        assert len(gaps) > 0
        assert any("22" in g.description for g in gaps)

    def test_compliant_resource_returns_empty(self):
        """Test compliant resource returns no gaps."""
        from src.compliance import ComplianceChecker

        checker = ComplianceChecker()
        resource = type(
            "Resource",
            (),
            {
                "type": "aws_s3_bucket",
                "name": "secure",
                "attributes": {"server_side_encryption_configuration": True, "versioning": True},
            },
        )()

        gaps = checker.check_resource(resource)

        assert len(gaps) == 0

    def test_check_multiple_resources(self):
        """Test checking multiple resources."""
        from src.compliance import ComplianceChecker

        checker = ComplianceChecker()
        resources = [
            type("Resource", (), {"type": "aws_s3_bucket", "name": "b1", "attributes": {}})(),
            type(
                "Resource",
                (),
                {
                    "type": "aws_db_instance",
                    "name": "db1",
                    "attributes": {"storage_encrypted": True},
                },
            )(),
        ]

        all_gaps = checker.check_resources(resources)

        assert len(all_gaps) > 0
