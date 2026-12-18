---
name: sec-container-kubernetes-hardening
description: >-
  Use when: Writing or reviewing Dockerfiles and Kubernetes Deployment/StatefulSet/DaemonSet manifests for production. Hardens Dockerfiles, container images, and Kubernetes Pod specifications using minimal base images, non-root execution, read-only root filesystems, dropped capabilities, and Pod Security Standards. Produces: Hardened multi-stage Dockerfile pinned by digest with non-root user. | Kích hoạt khi cần: Gia cố Container Image, Seccomp và chuẩn bảo mật Kubernetes Pod - Siết chặt Dockerfile, container image và cấu hình Kubernetes Pod bằng base image tối giản, chạy non-root, hệ thống tệp gốc chỉ đọc, bỏ capability và Pod Security Standards..
---

# Container Image Hardening, Seccomp, and Pod Security Standards (Gia cố Container Image, Seccomp và chuẩn bảo mật Kubernetes Pod)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-container-kubernetes-hardening`
> **VI Summary:** Siết chặt Dockerfile, container image và cấu hình Kubernetes Pod bằng base image tối giản, chạy non-root, hệ thống tệp gốc chỉ đọc, bỏ capability và Pod Security Standards.

## 1. When to Use / Khi nào kích hoạt
- Writing or reviewing Dockerfiles and Kubernetes Deployment/StatefulSet/DaemonSet manifests for production.
- Enforcing Kubernetes Pod Security Admission (Restricted profile) or Kyverno/OPA Gatekeeper policies.
- Reducing container image CVE count and runtime blast radius after a security audit.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Use multi-stage builds with minimal distroless or Alpine/Chainguard base images containing no package managers or shells in production.
- Run every container as a non-root UID with `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and all Linux capabilities dropped.
- Enforce Kubernetes Pod Security Standards (`restricted`) at the namespace level rather than relying on manual manifest reviews.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Dockerfile & Build Context** | Current Dockerfile(s), entrypoint scripts, and runtime dependencies. |
| **Kubernetes Manifests / Helm** | Pod specs, ServiceAccounts, RBAC roles, and NetworkPolicies. |
| **Runtime Needs** | Required writable paths (e.g., /tmp), listening ports (>= 1024), and external network egress. |
| **Cluster Version & CNI** | Kubernetes version and whether Calico/Cilium NetworkPolicies are enforced. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Harden Dockerfile and Image Provenance
  - Pin base images by immutable SHA256 digest and separate build tools from runtime artifacts using multi-stage builds.
  - Create a dedicated non-root user (UID >= 10001), avoid `COPY . .` without `.dockerignore`, and scan with Trivy.

### Step 2: Lock Down Pod SecurityContext
  - Set `runAsNonRoot: true`, `runAsUser: 10001`, `allowPrivilegeEscalation: false`, and `seccompProfile.type: RuntimeDefault`.
  - Set `capabilities.drop: ["ALL"]` and enable `readOnlyRootFilesystem: true` with explicit `emptyDir` mounts only for `/tmp` or cache dirs.

### Step 3: Restrict ServiceAccounts and RBAC
  - Set `automountServiceAccountToken: false` on Pods that do not call the Kubernetes API.
  - Bind dedicated per-workload ServiceAccounts to least-privilege Roles instead of `cluster-admin` or `default`.

### Step 4: Apply Default-Deny NetworkPolicies
  - Create a namespace default-deny ingress and egress NetworkPolicy.
  - Add explicit allow rules only for required DNS (UDP/TCP 53), ingress controller traffic, and specific database/API peers.

### Step 5: Enforce Namespace Pod Security Admission
  - Label production namespaces with `pod-security.kubernetes.io/enforce: restricted`.
  - Verify workloads start cleanly with read-only rootfs and non-root port binding (>= 1024).

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Mandatory Pod SecurityContext: runAsNonRoot=true, allowPrivilegeEscalation=false, readOnlyRootFilesystem=true, capabilities.drop=[ALL], seccompProfile=RuntimeDefault.
- Unprivileged Port Rule: Bind application servers to port >= 1024 (e.g., 8080) so NET_BIND_SERVICE is never needed.
- Forbidden Flags: Never set `privileged: true`, `hostNetwork: true`, `hostPID: true`, or mount `/var/run/docker.sock` in app Pods.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Using `:latest` tags in Dockerfiles or Kubernetes manifests, breaking reproducibility and rollback.
- [!] Leaving `automountServiceAccountToken: true` on internet-facing Pods, exposing cluster tokens to SSRF/RCE.
- [!] Shipping `curl`, `wget`, or `bash` inside production images, making post-exploitation trivial.

### Verification Checklist
- [ ] Hardened multi-stage Dockerfile pinned by digest with non-root user.
- [ ] Kubernetes manifest / Helm values enforcing `restricted` SecurityContext and `automountServiceAccountToken: false`.
- [ ] Default-deny + explicit-allow NetworkPolicy manifests.
- [ ] Trivy image scan report and `kubectl` dry-run verification against Pod Security Admission.
