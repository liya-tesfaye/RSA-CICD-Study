
import sys
import tempfile
from pathlib import Path

import analyze_workflows as analyzer


fixture = """\
name: Analyzer Test

on:
  pull_request_target:

permissions:
  contents: read

jobs:
  test:
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@0123456789012345678901234567890123456789

      - uses: actions/setup-python@v4

      - uses: ./local-action

      - run: echo "${{ github.event.pull_request.title }}"

      - run: echo "${{ secrets.TEST_SECRET }}"

      - run: echo "$GITHUB_TOKEN"

  reusable:
    uses: example/project/.github/workflows/test.yml@v1
"""


def main():
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)

        analyzer.SNAPSHOT_DIR = temp_path

        repo_path = temp_path / "test-repo" / "2026-03-18"
        repo_path.mkdir(parents=True)

        workflow_path = repo_path / "test.yml"
        workflow_path.write_text(fixture, encoding="utf-8")

        result = analyzer.inspect_workflow(workflow_path)
        safe_fixture = fixture.replace(
            'echo "${{ github.event.pull_request.title }}"',
            'echo "hello world"'
        )

        safe_path = repo_path / "safe-test.yml"
        safe_path.write_text(safe_fixture, encoding="utf-8")

        safe_result = analyzer.inspect_workflow(safe_path)

        checks = {
            "One full SHA action": result["step_actions_sha"] == 1,
            "One mutable action": result["step_actions_mutable"] == 1,
            "One local action classified separately": (
                result["step_actions_local"] == 1
            ),
            "One mutable reusable workflow": (
                result["reusable_mutable"] == 1
            ),
            "pull_request_target detected": (
                result["has_pull_request_target"] is True
            ),
            "Job-level write permission detected": (
                "contents=write" in result["permissions_findings"]
            ),
            "Possible injection detected": (
                "github\\.event\\." in
                result["potential_injection_findings"]
            ),
            "Secret reference detected": (
                result["secret_references"] == 1
            ),
            "Benign shell command not flagged": (
                safe_result["potential_injection_findings"] == ""
            ),
            "GITHUB_TOKEN reference detected": (
                result["github_token_references"] == 1
            ),
            "No parsing error": result["parse_error"] == "",
        }

        print("\nANALYZER TEST RESULTS\n")

        for name, passed in checks.items():
            print(f"{'PASS' if passed else 'FAIL'}: {name}")

        failures = sum(not passed for passed in checks.values())

        print(f"\n{len(checks) - failures}/{len(checks)} tests passed.")

        if failures:
            sys.exit(1)


if __name__ == "__main__":
    main()
