#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="161"
SKILL_SLUG="sec-container-kubernetes-hardening"
REPO_URL="https://github.com/vbc-official/sec-container-kubernetes-hardening.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Dockerfile & Build Context" "Current Dockerfile(s), entrypoint scripts, and runtime dependencies."
  printf '  - %s: %s\n' "Kubernetes Manifests / Helm" "Pod specs, ServiceAccounts, RBAC roles, and NetworkPolicies."
  printf '  - %s: %s\n' "Runtime Needs" "Required writable paths (e.g., /tmp), listening ports (>= 1024), and external network egress."
  printf '  - %s: %s\n' "Cluster Version & CNI" "Kubernetes version and whether Calico/Cilium NetworkPolicies are enforced."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Hardened multi-stage Dockerfile pinned by digest with non-root user."
  printf '%s\n' "2. [ ] Kubernetes manifest / Helm values enforcing `restricted` SecurityContext and `automountServiceAccountToken: false`."
  printf '%s\n' "3. [ ] Default-deny + explicit-allow NetworkPolicy manifests."
  printf '%s\n' "4. [ ] Trivy image scan report and `kubectl` dry-run verification against Pod Security Admission."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
