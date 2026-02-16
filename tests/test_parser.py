"""Tests for Terraform parser."""

from pathlib import Path
import tempfile


class TestTerraformParser:
    """Tests for TerraformParser."""

    def test_parse_single_resource(self):
        """Test parsing a single Terraform resource."""
        from src.parser import TerraformParser

        tf_content = """
resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"
}
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tf_file = Path(tmpdir) / "main.tf"
            tf_file.write_text(tf_content)

            parser = TerraformParser()
            resources = parser.parse(str(tf_file))

        assert len(resources) == 1
        assert resources[0].type == "aws_s3_bucket"
        assert resources[0].name == "example"

    def test_parse_multiple_resources(self):
        """Test parsing multiple resources."""
        from src.parser import TerraformParser

        tf_content = """
resource "aws_instance" "web" {
  ami           = "ami-12345"
  instance_type = "t2.micro"
}

resource "aws_s3_bucket" "data" {
  bucket = "data-bucket"
}
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tf_file = Path(tmpdir) / "main.tf"
            tf_file.write_text(tf_content)

            parser = TerraformParser()
            resources = parser.parse(str(tf_file))

        assert len(resources) == 2

    def test_parse_resource_with_attributes(self):
        """Test parsing resource with attributes."""
        from src.parser import TerraformParser

        tf_content = """
resource "aws_db_instance" "main" {
  identifier     = "mydb"
  engine         = "mysql"
  engine_version = "8.0"
  allocated_storage = 20
}
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tf_file = Path(tmpdir) / "main.tf"
            tf_file.write_text(tf_content)

            parser = TerraformParser()
            resources = parser.parse(str(tf_file))

        assert len(resources) == 1
        assert resources[0].type == "aws_db_instance"
        assert resources[0].attributes.get("engine") == "mysql"
        assert resources[0].attributes.get("allocated_storage") == 20

    def test_parse_directory(self):
        """Test parsing a directory of Terraform files."""
        from src.parser import TerraformParser

        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "main.tf").write_text("""
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
""")
            (Path(tmpdir) / "s3.tf").write_text("""
resource "aws_s3_bucket" "logs" {
  bucket = "logs-bucket"
}
""")

            parser = TerraformParser()
            resources = parser.parse_directory(tmpdir)

        assert len(resources) == 2

    def test_parse_empty_file(self):
        """Test parsing empty file returns no resources."""
        from src.parser import TerraformParser

        with tempfile.TemporaryDirectory() as tmpdir:
            tf_file = Path(tmpdir) / "empty.tf"
            tf_file.write_text("")

            parser = TerraformParser()
            resources = parser.parse(str(tf_file))

        assert len(resources) == 0
