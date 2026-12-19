"""Check the build's explicit plugin versions against the Maven Resolver lock."""
import re
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET  # nosemgrep - repository pom only

ROOT = Path(__file__).resolve().parents[2]


class BuildInputsTest(unittest.TestCase):
    def test_versioned_plugins_have_pom_and_jar_hashes(self):
        lock, = (ROOT / ".mvn/checksums").glob("checksums-central-*.sha256")
        hashes = {}
        for line in lock.read_text(encoding="utf-8").splitlines():
            digest, path = line.split()
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertNotIn(path, hashes, path)
            hashes[path] = digest

        plugins = set()
        for plugin in ET.parse(ROOT / "pom.xml").findall(".//{*}plugin"):
            version = plugin.findtext("{*}version")
            if version:
                plugins.add((plugin.findtext("{*}groupId", "org.apache.maven.plugins"),
                             plugin.findtext("{*}artifactId"), version))
        self.assertTrue(plugins)
        # The aggregate scan can use a different version from the release profile.
        workflow = (ROOT / ".github/workflows/security.yml").read_text(encoding="utf-8")
        aggregate = re.findall(r"(org\.cyclonedx):(cyclonedx-maven-plugin):([^:\s]+):makeAggregateBom", workflow)
        self.assertTrue(aggregate, "check the aggregate SBOM generator coordinates")
        for group, artifact, version in sorted(plugins.union(aggregate)):
            base = f"{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}"
            for extension in ("pom", "jar"):
                path = f"{base}.{extension}"
                with self.subTest(path=path):
                    self.assertTrue(path in hashes, f"missing trusted SHA-256 for {path}")
