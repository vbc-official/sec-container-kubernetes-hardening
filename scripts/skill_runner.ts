import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
