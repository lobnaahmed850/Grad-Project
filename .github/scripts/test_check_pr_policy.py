import unittest

from check_pr_policy import check


class PrPolicyTest(unittest.TestCase):
    def test_valid_task_pr(self):
        self.assertEqual(
            check("feat(auth): add login endpoint [GH-123]", "feature/GH-123-user-login", "develop"), [])

    def test_valid_breaking_change_and_scope_chars(self):
        self.assertEqual(check("feat(api)!: change response schema [PROJ-9]", "feature/PROJ-9-schema", "develop"), [])

    def test_docs_and_chore_types(self):
        self.assertEqual(check("docs(readme): update setup [GH-5]", "docs/GH-5-setup", "develop"), [])
        self.assertEqual(check("chore(ci): update pipeline [GH-6]", "chore/GH-6-pipeline", "develop"), [])

    def test_legacy_branch_names_are_rejected(self):
        for name in ("AI", "RF", "Lobna", "Net-Guard", "eval/unknown-attack-eval",
                     "engineering/integrated-netguard", "test2", "fix-stuff"):
            self.assertTrue(check("fix(x): y [GH-1]", name, "develop"), name)

    def test_title_needs_type_and_ticket(self):
        self.assertTrue(check("Add login", "feature/GH-1-login", "develop"))
        self.assertTrue(check("feat(auth): add login", "feature/GH-1-login", "develop"))
        self.assertTrue(check("Feat(auth): add login [GH-1]", "feature/GH-1-login", "develop"))
        self.assertTrue(check("feat(auth) add login [GH-1]", "feature/GH-1-login", "develop"))

    def test_uppercase_or_spaces_in_branch_rejected(self):
        self.assertTrue(check("feat(a): b [GH-1]", "feature/GH-1-User-Login", "develop"))
        self.assertTrue(check("feat(a): b [GH-1]", "feature/GH-1-user login", "develop"))
        self.assertTrue(check("feat(a): b [GH-1]", "feature/user-login", "develop"))

    def test_main_accepts_only_release_and_hotfix(self):
        self.assertTrue(check("feat(a): b [GH-1]", "feature/GH-1-login", "main"))
        self.assertEqual(check("chore(release): publish 1.4.0 [GH-7]", "release/1.4.0", "main"), [])
        self.assertEqual(check("fix(auth): correct token expiry [INC-42]", "hotfix/INC-42-token-expiry", "main"), [])

    def test_release_branch_takes_fixes_only(self):
        self.assertEqual(check("fix(checkout): handle timeout [GH-301]", "fix/GH-301-checkout-timeout", "release/1.4.0"), [])
        self.assertTrue(check("feat(a): b [GH-2]", "feature/GH-2-new", "release/1.4.0"))

    def test_back_merge_branches(self):
        title = "chore(release): back-merge 1.4.0 [GH-7]"
        self.assertEqual(check(title, "merge/release-1.4.0-into-develop", "develop"), [])
        self.assertEqual(check(title, "release/1.4.0", "develop"), [])
        self.assertEqual(check("fix(auth): correct expiry [INC-42]", "hotfix/INC-42-token-expiry", "release/1.4.0"), [])

    def test_summary_style_and_matching_ticket(self):
        for title in ("fix(x): got this. [GH-1]", "fix(x): Got this [GH-1]", "fix(x): got this [GH-2]"):
            self.assertTrue(check(title, "fix/GH-1-update", "develop"), title)

    def test_stacked_pr_base_is_not_policed(self):
        self.assertEqual(
            check("docs(x): y [GH-14]", "docs/GH-14-adopt", "fix/GH-14-restore-reverted-integration"), [])


if __name__ == "__main__":
    unittest.main()
