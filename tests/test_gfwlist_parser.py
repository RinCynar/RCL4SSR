import importlib.util
import pathlib
import unittest


MODULE_PATH = pathlib.Path(__file__).parents[1] / "scripts" / "gfwlist_parser.py"
SPEC = importlib.util.spec_from_file_location("gfwlist_parser", MODULE_PATH)
PARSER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PARSER)


class RemovePreservedDuplicatesTests(unittest.TestCase):
    def test_removes_only_exact_rules_outside_gfw_section(self):
        lines = [
            "DOMAIN-SUFFIX,manual.example",
            "# GFW list",
            "DOMAIN-SUFFIX,manual.example",
            "DOMAIN-SUFFIX,gfw.example",
            "# Custom rules",
            "DOMAIN-KEYWORD,manual",
        ]

        actual = PARSER.remove_preserved_duplicates(
            {"DOMAIN-SUFFIX,manual.example", "DOMAIN-SUFFIX,gfw.example"},
            lines,
            marker_idx=1,
            end_idx=4,
        )

        self.assertEqual(actual, {"DOMAIN-SUFFIX,gfw.example"})


if __name__ == "__main__":
    unittest.main()
