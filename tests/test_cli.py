"""Tests for CLI interface."""

from pathlib import Path
import tempfile
import sys


class TestCLI:
    """Tests for CLI interface."""

    def test_cli_parse_tf_file(self, capsys):
        """Test CLI can parse a Terraform file."""
        from src.cli import main

        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "main.tf").write_text("""
resource "aws_s3_bucket" "example" {
  bucket = "test-bucket"
}
""")

            sys.argv = ["cli", tmpdir]
            result = main()

        assert result == 1

    def test_cli_shows_compliance_gaps(self, capsys):
        """Test CLI shows compliance gaps."""
        from src.cli import main

        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "main.tf").write_text("""
resource "aws_s3_bucket" "example" {
  bucket = "test-bucket"
}
""")

            sys.argv = ["cli", tmpdir]
            main()

        captured = capsys.readouterr()
        assert "gap" in captured.out.lower() or "complianc" in captured.out.lower()

    def test_cli_exit_code_on_gaps(self):
        """Test CLI returns non-zero exit code when gaps found."""
        from src.cli import main

        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "main.tf").write_text("""
resource "aws_s3_bucket" "insecure" {
  bucket = "test-bucket"
}
""")

            sys.argv = ["cli", tmpdir]
            result = main()

        assert result == 1

    def test_cli_exit_code_no_gaps(self):
        """Test CLI returns zero when no gaps found."""
        from src.cli import main

        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "main.tf").write_text("""
resource "aws_s3_bucket" "secure" {
  bucket = "secure-bucket"
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
  versioning = true
}
""")

            sys.argv = ["cli", tmpdir]
            result = main()

        assert result == 0
