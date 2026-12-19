
import os
import re
import csv
import yaml

SNAPSHOT_DIR = "data/workflow_snapshots"
RESULTS_DIR = "results"

os.makedirs(RESULTS_DIR, exist_ok=True)


def load_yaml(file_path):
    """Load a GitHub Actions YAML workflow."""
    try:
        with open(file_path, "r", encoding="utf-8-sig") as file:
            return yaml.safe_load(file) or {}
    except Exception as error:
        print(f"Could not read {file_path}: {error}")
        return None


def classify_reference(reference):
    """Classify a GitHub action or reusable workflow reference."""

    if not isinstance(reference, str):
        return None

    if reference.startswith("./"):
        return None

    if "@" not in reference:
        return "UNCLASSIFIED"

    version = reference.rsplit("@", 1)[1]

    if re.fullmatch(r"[0-9a-fA-F]{40}", version):
        return "FULL_SHA"

    if version.startswith("refs/heads/"):
        return "MUTABLE_BRANCH"

    if version.startswith("refs/tags/"):
        return "MUTABLE_TAG"

    if version in ("main", "master", "develop"):
        return "MUTABLE_BRANCH"

    return "MUTABLE_TAG_OR_BRANCH"


def inspect_workflow(data):
    """Extract security measurements from one workflow."""

    result = {
        "step_actions_sha": 0,
        "step_actions_mutable": 0,
        "reusable_workflows_sha": 0,
        "reusable_workflows_mutable": 0,
        "unclassified_references": 0,
        "permissions_status": "MISSING",
        "write_permissions": 0,
        "write_all": False,
        "pull_request": False,
        "pull_request_target": False,
        "untrusted_shell_expressions": 0,
        "secret_references": 0,
        "github_token_references": 0,
        "oidc_permissions": False,
        "references_evidence": [],
        "injection_evidence": []
    }

    if not isinstance(data, dict):
        return result

    # 1. Workflow-level permissions
    permissions = data.get("permissions")

    if permissions is not None:
        result["permissions_status"] = "EXPLICIT"

        if permissions == "write-all":
            result["write_all"] = True
        elif isinstance(permissions, dict):
            result["write_permissions"] += sum(
                1 for value in permissions.values()
                if value == "write"
            )

            if permissions.get("id-token") == "write":
                result["oidc_permissions"] = True

    # 2. Event triggers
    triggers = data.get("on", data.get(True, []))

    if isinstance(triggers, dict):
        result["pull_request"] = "pull_request" in triggers
        result["pull_request_target"] = (
            "pull_request_target" in triggers
        )

    elif isinstance(triggers, list):
        result["pull_request"] = "pull_request" in triggers
        result["pull_request_target"] = (
            "pull_request_target" in triggers
        )

    elif isinstance(triggers, str):
        result["pull_request"] = triggers == "pull_request"
        result["pull_request_target"] = (
            triggers == "pull_request_target"
        )

    # 3. Jobs, permissions, actions and shell commands
    jobs = data.get("jobs", {})

    if not isinstance(jobs, dict):
        return result

    for job_name, job in jobs.items():

        if not isinstance(job, dict):
            continue

        # Job-level permissions
        job_permissions = job.get("permissions")

        if isinstance(job_permissions, dict):
            result["write_permissions"] += sum(
                1 for value in job_permissions.values()
                if value == "write"
            )

            if job_permissions.get("id-token") == "write":
                result["oidc_permissions"] = True

        # Reusable workflow
        reusable = job.get("uses")

        if reusable:
            classification = classify_reference(reusable)

            if classification == "FULL_SHA":
                result["reusable_workflows_sha"] += 1
            elif classification and classification.startswith("MUTABLE"):
                result["reusable_workflows_mutable"] += 1
            elif classification == "UNCLASSIFIED":
                result["unclassified_references"] += 1

            result["references_evidence"].append(
                f"Reusable workflow: {reusable} [{classification}]"
            )

        steps = job.get("steps", [])

        if not isinstance(steps, list):
            continue

        for step in steps:

            if not isinstance(step, dict):
                continue

            # Step-level action references
            reference = step.get("uses")

            if reference:
                classification = classify_reference(reference)

                if classification == "FULL_SHA":
                    result["step_actions_sha"] += 1
                elif classification and classification.startswith("MUTABLE"):
                    result["step_actions_mutable"] += 1
                elif classification == "UNCLASSIFIED":
                    result["unclassified_references"] += 1

                result["references_evidence"].append(
                    f"Action: {reference} [{classification}]"
                )

            # Inspect shell commands for possible injection
            run_command = step.get("run", "")

            if isinstance(run_command, str):
                expressions = re.findall(
                    r"\$\{\{\s*github\.(event|head_ref|ref|sha)[^}]*\}\}",
                    run_command
                )

                for expression in expressions:
                    result["untrusted_shell_expressions"] += 1
                    result["injection_evidence"].append(
                        run_command.strip()
                    )

    # 4. Search workflow text for credential references
    text = yaml.dump(data)

    result["secret_references"] = len(
        re.findall(r"\$\{\{\s*secrets\.", text)
    )

    result["github_token_references"] = len(
        re.findall(r"GITHUB_TOKEN", text)
    )

    return result


def analyze_all():
    workflow_results = []

    for root, directories, files in os.walk(SNAPSHOT_DIR):

        for filename in files:

            if not filename.lower().endswith((".yml", ".yaml")):
                continue

            file_path = os.path.join(root, filename)

            relative_path = os.path.relpath(
                file_path, SNAPSHOT_DIR
            )

            parts = relative_path.split(os.sep)

            if len(parts) < 3:
                continue

            repository = parts[0]
            snapshot = parts[1]

            data = load_yaml(file_path)

            if data is None:
                continue

            metrics = inspect_workflow(data)

            row = {
                "repository": repository,
                "snapshot": snapshot,
                "workflow": os.path.relpath(
                    file_path, SNAPSHOT_DIR
                ),
                **metrics
            }

            workflow_results.append(row)

    # Save workflow-level results
    output_file = os.path.join(
        RESULTS_DIR, "pilot-analysis.csv"
    )

    columns = [
        "repository", "snapshot", "workflow",
        "step_actions_sha", "step_actions_mutable",
        "reusable_workflows_sha",
        "reusable_workflows_mutable",
        "unclassified_references",
        "permissions_status", "write_permissions",
        "write_all", "pull_request",
        "pull_request_target",
        "untrusted_shell_expressions",
        "secret_references", "github_token_references",
        "oidc_permissions",
        "references_evidence", "injection_evidence"
    ]

    with open(output_file, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in workflow_results:
            row["references_evidence"] = " | ".join(
                row["references_evidence"]
            )
            row["injection_evidence"] = " | ".join(
                row["injection_evidence"]
            )
            writer.writerow(row)

    print(f"\nAnalyzed {len(workflow_results)} workflow snapshots.")
    print(f"Results saved to {output_file}")


if __name__ == "__main__":
    analyze_all()