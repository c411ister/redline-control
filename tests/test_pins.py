#!/usr/bin/env python3
"""REQ-17: everything the spike evaluated is pinned, so an upgrade cannot happen silently."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIGEST = r"@sha256:[0-9a-f]{64}"


class PinTests(unittest.TestCase):
    def test_images_are_pinned_by_digest(self):
        for path in ("lab/vm/Containerfile", "lab/vm/sandbox-image/Containerfile"):
            froms = re.findall(r"^FROM\s+(\S+)", (ROOT / path).read_text(), re.M)
            self.assertTrue(froms, path)
            for image in froms:
                self.assertRegex(image, DIGEST, path)
        self.assertRegex((ROOT / "lab/vm/lab-up.sh").read_text(), r"\nIMG=\S+" + DIGEST)
        self.assertRegex((ROOT / "redline/enforcement.py").read_text(), r'"nvcr\.io/nvidia/base/ubuntu' + DIGEST)

    def test_openshell_package_and_version(self):
        prov = (ROOT / "lab/vm/provision.sh").read_text()
        self.assertRegex(prov, r"DEB=openshell_0\.1\.7-1_amd64\.deb")
        self.assertRegex(prov, r"SHA=[0-9a-f]{64}")
        self.assertIn('SUPPORTED_OPENSHELL = "0.1.7"', (ROOT / "redline/enforcement.py").read_text())
        self.assertIn("**0.1.7**", (ROOT / "docs/adr/0001-enforcement-technology.md").read_text())

    def test_vm_base_image_is_pinned(self):
        up = (ROOT / "lab/vm/up.sh").read_text()
        self.assertRegex(up, r"BASE_SHA256=[0-9a-f]{64}")
        self.assertIn('sha256sum -c --quiet', up)

    def test_python_dependencies_are_pinned(self):
        for f in ("requirements.txt", "requirements-dev.txt"):
            for line in (ROOT / f).read_text().splitlines():
                if line and not line.startswith(("#", "-r")):
                    self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[0-9][\w.]*$", f)


if __name__ == "__main__":
    unittest.main()
