"""The publishing rules that must not change by accident: a push never moves `latest`, and only the release by hand does."""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOWS = ROOT / ".github" / "workflows"


def test_a_push_only_publishes_beta():
    text = (FLOWS / "docker-image.yml").read_text()
    tags = re.search(r"tags: \|\n((?: {12}\S.*\n)+)", text).group(1)
    assert "value=beta" in tags and "-beta" in tags and "latest" not in tags
    assert "imagetools" not in text


def test_only_a_person_can_start_a_release():
    text = (FLOWS / "release.yml").read_text()
    triggers = re.search(r"^on:\n((?: .*\n)+)", text, re.M).group(1)
    assert re.findall(r"^  (\w+):", triggers, re.M) == ["workflow_dispatch"]
    assert "${{ inputs.version }}" in text and text.count("${{ inputs.version }}") == 1            # only as a variable, never inside a command


def test_a_release_needs_a_changelog_entry():
    def run(*args):
        return subprocess.run([sys.executable, ROOT / "contrib" / "changelog_covers.py", *args], capture_output=True, text=True, check=False)

    assert "0.5.36" in run("0.5.36", "0.5.31").stdout
    assert run("99.0.1", "99.0.0").returncode == 1
