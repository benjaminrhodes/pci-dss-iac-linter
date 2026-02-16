"""Tests for PCI DSS mapper."""



class TestPCIDSSMapper:
    """Tests for PCIDSSMapper."""

    def test_map_s3_bucket_encryption(self):
        """Test mapping S3 bucket to PCI DSS requirements."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        resource = type(
            "Resource",
            (),
            {"type": "aws_s3_bucket", "name": "example", "attributes": {"bucket": "test-bucket"}},
        )()

        controls = mapper.map_resource(resource)

        assert len(controls) > 0
        assert any("3.4" in c for c in controls)

    def test_map_rds_encryption(self):
        """Test mapping RDS instance to PCI DSS requirements."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        resource = type(
            "Resource",
            (),
            {"type": "aws_db_instance", "name": "main", "attributes": {"storage_encrypted": True}},
        )()

        controls = mapper.map_resource(resource)

        assert len(controls) > 0

    def test_map_security_group(self):
        """Test mapping security group to PCI DSS requirements."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        resource = type(
            "Resource", (), {"type": "aws_security_group", "name": "web", "attributes": {}}
        )()

        controls = mapper.map_resource(resource)

        assert len(controls) > 0

    def test_map_iam_policy(self):
        """Test mapping IAM policy to PCI DSS requirements."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        resource = type(
            "Resource", (), {"type": "aws_iam_policy", "name": "admin", "attributes": {}}
        )()

        controls = mapper.map_resource(resource)

        assert len(controls) > 0
        assert any("7" in c for c in controls)

    def test_unknown_resource_returns_empty(self):
        """Test unknown resource type returns empty controls."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        resource = type(
            "Resource", (), {"type": "unknown_resource", "name": "test", "attributes": {}}
        )()

        controls = mapper.map_resource(resource)

        assert controls == []

    def test_get_all_controls(self):
        """Test getting all PCI DSS controls."""
        from src.mapper import PCIDSSMapper

        mapper = PCIDSSMapper()
        controls = mapper.get_all_controls()

        assert len(controls) > 0
        assert "3.4" in controls
        assert "7.1" in controls
        assert "8.2" in controls
