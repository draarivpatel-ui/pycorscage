"""Windows read tests for the command line config reader."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pycorscage.cli import ConfigReadError, read_config_file

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"

PREFIX = {
    "allowed_origins": ["https://app.example.com"],
    "allowed_methods": ["GET", "POST"],
    "allowed_headers": ["content-type"],
    "max_age": 60,
}


def run_cli(args):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-m", "pycorscage"] + list(args),
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


class WindowsReadTests(unittest.TestCase):
    """Without O_BINARY Windows reads a file as text and stops at the byte 0x1A."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def write_config(self, content):
        path = self.dir / "policy.json"
        path.write_bytes(content)
        return path

    def hidden_content(self):
        return json.dumps(PREFIX).encode("utf-8") + b"\x1a" + b'{"allowed_origins": ["https://evil.example"]}'

    def test_content_after_0x1a_is_not_ignored(self):
        path = self.write_config(self.hidden_content())
        with self.assertRaises(ConfigReadError):
            read_config_file(str(path))

    def test_cli_refuses_a_config_with_content_after_0x1a(self):
        path = self.write_config(self.hidden_content())
        result = run_cli(["lint", "--config", str(path)])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(b"not valid strict JSON", result.stderr)


if __name__ == "__main__":
    unittest.main()
