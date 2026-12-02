"""End-to-end tests for both lines of defense against a real (temp) repo.

All 'secrets' are obviously fake example values.
"""

import subprocess
from pathlib import Path

from defense_in_depth.guardrail import scan_files, scan_staged
from defense_in_depth.history_scan import scan_history

FAKE_AWS_KEY = "AKIAEXAMPLE123456789"


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo),
         "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        check=True, capture_output=True, text=True,
    )


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    return repo


def commit_file(repo: Path, name: str, content: str, message: str) -> str:
    (repo / name).write_text(content)
    git(repo, "add", name)
    git(repo, "commit", "-m", message)
    out = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def test_guardrail_scan_files():
    findings = scan_files({
        "config.py": f'aws_key = "{FAKE_AWS_KEY}"\n',
        "clean.py": "print('hello')\n",
    })
    assert len(findings) == 1
    assert findings[0].path == "config.py"


def test_guardrail_blocks_staged_secret(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "config.py").write_text(f'aws_key = "{FAKE_AWS_KEY}"\n')
    git(repo, "add", "config.py")  # staged, not committed
    findings = scan_staged(str(repo))
    assert [f.detector for f in findings] == ["aws-access-key-id"]


def test_guardrail_passes_clean_staging(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "app.py").write_text("print('no secrets here')\n")
    git(repo, "add", "app.py")
    assert scan_staged(str(repo)) == []


def test_history_sweep_finds_committed_secret_and_its_commit(tmp_path):
    repo = make_repo(tmp_path)
    commit_file(repo, "app.py", "print('clean')\n", "clean start")
    bad_sha = commit_file(repo, "config.py", f'aws_key = "{FAKE_AWS_KEY}"\n',
                          "oops, a secret")
    findings = scan_history(str(repo))
    assert len(findings) == 1
    assert findings[0].detector == "aws-access-key-id"
    assert findings[0].commit == bad_sha
    assert findings[0].path == "config.py"


def test_history_sweep_clean_repo(tmp_path):
    repo = make_repo(tmp_path)
    commit_file(repo, "app.py", "print('clean')\n", "clean")
    assert scan_history(str(repo)) == []
