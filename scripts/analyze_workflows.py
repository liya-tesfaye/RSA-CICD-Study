
import csv
import re
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_DIR = ROOT / "data" / "workflow_snapshots"
OUTPUT_FILE = ROOT / "results" / "pilot-analysis-v2.csv"

SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")

# These GitHub context values can contain data supplied by users.
UNTRUSTED_PATTERNS = [
    r"github\.event\.",
    r"github\.head_ref",
    r"github\.event_path",
]

def mapping_value(node, key):
    """Get a value from a YAML mapping node."""
    if not isinstance(node, MappingNode):
        return None

    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode) and key_node.value == key:
            return value_node

    return None


def scalar_value(node):
    if isinstance(node, ScalarNode):
        return node.value
    return None


def node_to_python(node):
    """Convert a YAML node into ordinary Python values."""
    if isinstance(node, ScalarNode):
        return node.value

    if isinstance(node, SequenceNode):
        return [node_to_python(item) for item in node.value]

    if isinstance(node, MappingNode):
        result = {}
        for key_node, value_node in node.value:
            key = scalar_value(key_node)
            if key is not None:
                result[key] = node_to_python(value_node)
        return result

    return None


def get_line(node):
    if node is None:
        return ""
    return str(node.start_mark.line + 1)


def classify_reference(reference):
    """Classify an external GitHub action or reusable workflow."""
    if not reference:
        return "UNCLASSIFIED"

    reference = reference.strip()

    if reference.startswith("./"):
        return "LOCAL_ACTION"

    if reference.startswith("docker://"):
        return "DOCKER_ACTION"

    if "@" not in reference:
        return "UNCLASSIFIED"

    version = reference.rsplit("@", 1)[1]

    if SHA_PATTERN.fullmatch(version):
        return "FULL_SHA"

    return "MUTABLE_TAG_OR_BRANCH"


def inspect_permissions(node, scope, findings):
    if node is None:
        findings.append(f"{scope}: MISSING")
        return

    permissions = node_to_python(node)

    if not isinstance(permissions, dict):
        value = str(permissions).lower()

        if value in ("write-all", "read-all"):
            findings.append(f"{scope}: {value.upper()}")
        else:
            findings.append(f"{scope}: NON_STANDARD")
        return

    if not permissions:
        findings.append(f"{scope}: EMPTY")
        return

    for permission, access in permissions.items():
        findings.append(
            f"{scope}: {permission}={access} "
            f"(line {get_line(node)})"
            )


def get_triggers(on_node):
    if on_node is None:
        return []

    if isinstance(on_node, ScalarNode):
        return [on_node.value]

    if isinstance(on_node, SequenceNode):
        return [
            item.value for item in on_node.value
            if isinstance(item, ScalarNode)
        ]

    if isinstance(on_node, MappingNode):
        return [
            key.value for key, value in on_node.value
            if isinstance(key, ScalarNode)
        ]

    return []


def inspect_workflow(file_path):
    relative = file_path.relative_to(SNAPSHOT_DIR)
    parts = relative.parts

    repository = parts[0] if len(parts) > 0 else ""
    snapshot = parts[1] if len(parts) > 1 else ""

    result = {
        "repository": repository,
        "snapshot": snapshot,
        "workflow": str(relative),
        "step_actions_sha": 0,
        "step_actions_mutable": 0,
        "step_actions_local": 0,
        "step_actions_other": 0,
        "reusable_sha": 0,
        "reusable_mutable": 0,
        "reusable_other": 0,
        "permissions_findings": "",
        "triggers": "",
        "has_pull_request_target": False,
        "potential_injection_findings": "",
        "secret_references": 0,
        "github_token_references": 0,
        "reference_evidence": "",
        "injection_evidence": "",
        "parse_error": "",
    }

    try:
        content = file_path.read_text(encoding="utf-8")
        root = yaml.compose(content, Loader=yaml.BaseLoader)

        if not isinstance(root, MappingNode):
            return result

        # Workflow triggers
        on_node = mapping_value(root, "on")
        triggers = get_triggers(on_node)

        result["triggers"] = "; ".join(triggers)
        result["has_pull_request_target"] = (
            "pull_request_target" in triggers
        )

        # Workflow-level permissions
        permission_findings = []
        workflow_permissions = mapping_value(root, "permissions")

        inspect_permissions(
            workflow_permissions,
            "WORKFLOW",
            permission_findings
        )

        # Jobs
        jobs_node = mapping_value(root, "jobs")

        if isinstance(jobs_node, MappingNode):
            for job_key, job_node in jobs_node.value:
                job_name = scalar_value(job_key) or "unknown"

                # Job-level permissions
                job_permissions = mapping_value(
                    job_node, "permissions"
                )

                if job_permissions is not None:
                    inspect_permissions(
                        job_permissions,
                        f"JOB:{job_name}",
                        permission_findings
                    )

                # Reusable workflow references

                # Reusable workflow references
                job_uses = mapping_value(job_node, "uses")

                if job_uses is not None:
                    reference = scalar_value(job_uses)
                    classification = classify_reference(reference)

                    if classification == "FULL_SHA":
                        result["reusable_sha"] += 1
                    elif classification == "MUTABLE_TAG_OR_BRANCH":
                        result["reusable_mutable"] += 1
                    else:
                        result["reusable_other"] += 1

                    result["reference_evidence"] += (
                        f"Reusable workflow: {reference} "
                        f"[{classification}] "
                        f"(line {get_line(job_uses)}) | "
                    )


                # Step-level actions
                steps_node = mapping_value(job_node, "steps")

                if isinstance(steps_node, SequenceNode):
                    for step in steps_node.value:
                        uses_node = mapping_value(step, "uses")


                        if uses_node is not None:
                            reference = scalar_value(uses_node)
                            classification = classify_reference(reference)

                            if classification == "FULL_SHA":
                                result["step_actions_sha"] += 1
                            elif classification == "MUTABLE_TAG_OR_BRANCH":
                                result["step_actions_mutable"] += 1
                            elif classification == "LOCAL_ACTION":
                                result["step_actions_local"] += 1
                            else:
                                result["step_actions_other"] += 1

                            result["reference_evidence"] += (
                                f"Action: {reference} "
                                f"[{classification}] "
                                f"(line {get_line(uses_node)}) | "
                            )


                        # Inspect shell commands for possible injection
                        run_node = mapping_value(step, "run")

                        if run_node is not None:
                            command = scalar_value(run_node) or ""

                            for pattern in UNTRUSTED_PATTERNS:
                                matches = re.findall(
                                    pattern,
                                    command,
                                    flags=re.IGNORECASE
                                )

                                if matches:
                                    evidence = (
                                        f"Job {job_name}, "
                                        f"line {get_line(run_node)}: "
                                        f"possible untrusted expression "
                                        f"matching {pattern}"
                                    )

                                    result[
                                        "potential_injection_findings"
                                    ] += evidence + " | "

                                    result["injection_evidence"] += (
                                        command.replace("\n", " ")[:500]
                                        + " | "
                                    )
                                    break

        result["permissions_findings"] = " | ".join(
            permission_findings
        )

        # Count references in the original text.
        result["secret_references"] = len(
            re.findall(r"\$\{\{\s*secrets\.", content)
        )

        result["github_token_references"] = len(
            re.findall(r"GITHUB_TOKEN", content, re.IGNORECASE)
        )

    except Exception as error:
        result["parse_error"] = str(error)

    return result


def main():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    workflow_files = list(SNAPSHOT_DIR.rglob("*.yml"))
    workflow_files += list(SNAPSHOT_DIR.rglob("*.yaml"))

    results = []

    for file_path in workflow_files:
        results.append(inspect_workflow(file_path))

    if not results:
        print("No workflow files found.")
        return

    fieldnames = list(results[0].keys())

    with OUTPUT_FILE.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames
        )
        writer.writeheader()
        writer.writerows(results)

    errors = sum(
        1 for row in results if row["parse_error"]
    )

    print(f"Analyzed {len(results)} workflow snapshots.")
    print(f"Parsing errors: {errors}")
    print(f"Results saved to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
