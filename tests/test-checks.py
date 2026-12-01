#testing the checks
#Run from the project root:
# python tests/test-checks.py -v
import os
import sys
import unittest

#Let the test find parser.py and checks.py in the project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parser import parse_text
from checks import check_permissive, check_duplicates, check_shadowed

class ChecksTests(unittest.TestCase):

    def test_permissive_policy(self):
        ruleset = parse_text(":INPUT ACCEPT [0:0]")
        findings = check_permissive(ruleset)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "permissive_policy")

    def test_permissive_rule(self):
        ruleset = parse_text("-A INPUT -j ACCEPT")
        findings = check_permissive(ruleset)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "permissive_rule")


    def test_duplicates(self):
        ruleset = parse_text("""
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
""")
        findings = check_duplicates(ruleset)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].positions, [1, 2])

    def test_shadowed(self):
        ruleset = parse_text("""
-A INPUT -p tcp -j ACCEPT
-A INPUT -p tcp --dport 22 -j DROP
""")

        findings = check_shadowed(ruleset)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].positions, [1, 2])

    def test_duplicate_is_not_also_shadowed(self):
        ruleset = parse_text("""
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
""")
        self.assertEqual(check_shadowed(ruleset), [])
        self.assertEqual(len(check_duplicates(ruleset)), 1)

    def test_no_findings(self):
        ruleset = parse_text("""
:INPUT DROP [0:0]
-A INPUT -p tcp --dport 22 -j DROP
""")
        self.assertEqual(check_permissive(ruleset), [])
        self.assertEqual(check_duplicates(ruleset), [])
        self.assertEqual(check_shadowed(ruleset), [])

if __name__ == "__main__":
    unittest.main()