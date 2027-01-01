import subprocess
import tempfile
import unittest
from pathlib import Path

import public_repo_guard as guard


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'fixture')
        self.git('config', 'user.email', '1+fixture@users.noreply.github.com')
        self.write('README.md', '# Fixture\n[Docs](docs/README.md)\n')
        self.write('docs/README.md', '# Docs\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'baseline')
        self.base = self.git('rev-parse', 'HEAD').strip()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], text=True)

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def issues(self, ref='index'):
        return {x['category'] for x in guard.inspect(self.repo, ref, 'fixture/product')['issues']}

    def test_index_not_unstaged(self):
        self.write('README.md', '# Fixture\n' + '/Users/' + 'real-person/private.txt\n')
        self.assertFalse(self.issues())
        self.git('add', 'README.md')
        self.assertIn('absolute-home-path', self.issues())
        self.write('README.md', '# safe\n')
        self.assertIn('absolute-home-path', self.issues())

    def test_root_docs_and_removed_link(self):
        self.write('README.ja.md', '# Japanese\n')
        self.git('add', 'README.ja.md')
        self.git('rm', '-q', 'docs/README.md')
        self.assertEqual(self.issues(), {'root-markdown', 'missing-required-doc', 'missing-repository-link'})

    def test_private_files_and_tokens(self):
        self.write('scripts/__pycache__/fixture.pyc', 'cache')
        self.write('.env', 'example')
        self.write('Notes.txt', 'ghp_'[:3] + '_' + 'a' * 35)
        self.git('add', '.')
        self.assertTrue({'generated-python-cache', 'private-or-generated-file', 'github-token'} <= self.issues())

    def test_historical_deleted_data_still_blocked(self):
        self.write('secret.txt', '/Users/' + 'real-person/private.txt')
        self.git('add', 'secret.txt')
        self.git('commit', '-qm', 'temporary')
        self.git('rm', '-q', 'secret.txt')
        self.git('commit', '-qm', 'remove')
        self.assertFalse(self.issues('HEAD'))
        findings = guard.check_history(self.repo, self.base, 'HEAD', 'fixture')
        self.assertIn('absolute-home-path-in-new-history', {x['category'] for x in findings})

    def test_identity_and_public_links(self):
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.assertTrue(guard.identity_issues(self.repo))
        self.write('README.md', '[broken](https://github.com/fixture/product/blob/main/NOTICE)')
        self.git('add', 'README.md')
        self.git('commit', '-qm', 'bad identity')
        self.assertIn('missing-repository-link', self.issues('HEAD'))
        self.assertIn('non-noreply-commit', {x['category'] for x in guard.check_history(self.repo, self.base, 'HEAD', 'fixture')})

    def test_allowed_synthetic_and_third_party_urls(self):
        self.write('README.md', '/Users/' + 'synthetic-owner/project\nhttps://example.org/home/customer\n[Docs](docs/README.md)')
        self.git('add', 'README.md')
        self.assertFalse(self.issues())


if __name__ == '__main__':
    unittest.main()
