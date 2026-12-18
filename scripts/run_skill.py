#!/usr/bin/env python3
"""Python runner and input validator for sec-container-kubernetes-hardening."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "161",
  "slug": "sec-container-kubernetes-hardening",
  "title": "Container Image Hardening, Seccomp, and Pod Security Standards",
  "description": "Hardens Dockerfiles, container images, and Kubernetes Pod specifications using minimal base images, non-root execution, read-only root filesystems, dropped capabilities, and Pod Security Standards.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Dockerfile & Build Context",
      "detail": "Current Dockerfile(s), entrypoint scripts, and runtime dependencies."
    },
    {
      "field": "Kubernetes Manifests / Helm",
      "detail": "Pod specs, ServiceAccounts, RBAC roles, and NetworkPolicies."
    },
    {
      "field": "Runtime Needs",
      "detail": "Required writable paths (e.g., /tmp), listening ports (>= 1024), and external network egress."
    },
    {
      "field": "Cluster Version & CNI",
      "detail": "Kubernetes version and whether Calico/Cilium NetworkPolicies are enforced."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Harden Dockerfile and Image Provenance",
      "actions": [
        "Pin base images by immutable SHA256 digest and separate build tools from runtime artifacts using multi-stage builds.",
        "Create a dedicated non-root user (UID >= 10001), avoid `COPY . .` without `.dockerignore`, and scan with Trivy."
      ]
    },
    {
      "stepTitle": "Lock Down Pod SecurityContext",
      "actions": [
        "Set `runAsNonRoot: true`, `runAsUser: 10001`, `allowPrivilegeEscalation: false`, and `seccompProfile.type: RuntimeDefault`.",
        "Set `capabilities.drop: [\"ALL\"]` and enable `readOnlyRootFilesystem: true` with explicit `emptyDir` mounts only for `/tmp` or cache dirs."
      ]
    },
    {
      "stepTitle": "Restrict ServiceAccounts and RBAC",
      "actions": [
        "Set `automountServiceAccountToken: false` on Pods that do not call the Kubernetes API.",
        "Bind dedicated per-workload ServiceAccounts to least-privilege Roles instead of `cluster-admin` or `default`."
      ]
    },
    {
      "stepTitle": "Apply Default-Deny NetworkPolicies",
      "actions": [
        "Create a namespace default-deny ingress and egress NetworkPolicy.",
        "Add explicit allow rules only for required DNS (UDP/TCP 53), ingress controller traffic, and specific database/API peers."
      ]
    },
    {
      "stepTitle": "Enforce Namespace Pod Security Admission",
      "actions": [
        "Label production namespaces with `pod-security.kubernetes.io/enforce: restricted`.",
        "Verify workloads start cleanly with read-only rootfs and non-root port binding (>= 1024)."
      ]
    }
  ],
  "rules": [
    "Mandatory Pod SecurityContext: runAsNonRoot=true, allowPrivilegeEscalation=false, readOnlyRootFilesystem=true, capabilities.drop=[ALL], seccompProfile=RuntimeDefault.",
    "Unprivileged Port Rule: Bind application servers to port >= 1024 (e.g., 8080) so NET_BIND_SERVICE is never needed.",
    "Forbidden Flags: Never set `privileged: true`, `hostNetwork: true`, `hostPID: true`, or mount `/var/run/docker.sock` in app Pods."
  ],
  "pitfalls": [
    "Using `:latest` tags in Dockerfiles or Kubernetes manifests, breaking reproducibility and rollback.",
    "Leaving `automountServiceAccountToken: true` on internet-facing Pods, exposing cluster tokens to SSRF/RCE.",
    "Shipping `curl`, `wget`, or `bash` inside production images, making post-exploitation trivial."
  ],
  "checklist": [
    "Hardened multi-stage Dockerfile pinned by digest with non-root user.",
    "Kubernetes manifest / Helm values enforcing `restricted` SecurityContext and `automountServiceAccountToken: false`.",
    "Default-deny + explicit-allow NetworkPolicy manifests.",
    "Trivy image scan report and `kubectl` dry-run verification against Pod Security Admission."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def export_markdown_report(payload: Dict[str, Any], out_path: Path) -> None:
    """Write a complete Markdown audit and checklist report to disk."""
    validation = validate_payload(payload)
    sections = [
        render_runbook(payload),
        "",
        "## Readiness Assessment",
        f"- Ready: {validation['ready']}",
        f"- Readiness Score: {validation['readinessPercent']}%",
        f"- Missing Fields: {', '.join(validation['missingFields']) or 'None'}",
        "",
        "## Key Rules & Guardrails",
    ]
    for rule in SKILL_SPEC["rules"]:
        sections.append(f"- {rule}")
    sections.append("")
    sections.append("## Common Pitfalls")
    for pitfall in SKILL_SPEC["pitfalls"]:
        sections.append(f"- {pitfall}")
    out_path.write_text("\n".join(sections) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
