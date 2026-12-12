"""Guard the root go.mod that keeps Go's resolver on the v1 tags."""

import pathlib
import unittest


class GoModuleTests(unittest.TestCase):
    def test_root_module_keeps_its_v1_path(self):
        # The root go.mod, without a /v2 suffix, makes every v2 tag an invalid version of this
        # module, so `go install ...@latest` and `go list -m -versions` stay on the Go v1 tags.
        # Removing it, or renaming the module, would expose the Rust v2 tags to Go's resolver.
        text = pathlib.Path(__file__).with_name("go.mod").read_text(encoding="utf-8")
        self.assertEqual(text.splitlines()[0], "module github.com/CyberKiska/lxmf-vanity-address-generator")
