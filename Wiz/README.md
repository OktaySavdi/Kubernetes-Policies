# Wiz Custom Configuration Rules

This folder contains **Wiz Custom Configuration Rules** written in Rego, covering the same policy domains as the OPA Gatekeeper policies enforced at admission time. Wiz evaluates these rules continuously against your cloud and Kubernetes resources via CSPM scanning, providing a second layer of visibility for drift detection, audit reporting, and posture management.

---

## Folder Structure

```
Wiz/
├── security/
│   ├── disallow-latest-tag.rego            # Image must use specific tag/digest
│   ├── disallow-host-namespaces.rego       # Block hostNetwork / hostPID / hostIPC
│   ├── disallow-host-ports.rego            # Block container hostPort bindings
│   ├── disallow-share-process-namespace.rego
│   ├── disallow-secrets-from-env.rego      # Secrets must not be injected as env vars
│   ├── disallow-unsafe-sysctls.rego        # Only safe namespaced sysctls allowed
│   ├── disallow-host-path.rego             # Block hostPath volume mounts
│   ├── disallow-nodeport-services.rego     # Block NodePort service type
│   └── require-security-context.rego       # Container hardening (caps, seccomp, root, rofs)
│
├── ha-reliability/
│   ├── require-minimum-replicas.rego       # >= 2 replicas (ha-exempt label to opt out)
│   ├── require-liveness-probe.rego
│   ├── require-readiness-probe.rego
│   ├── pdb-maxunavailable-nonzero.rego     # PDB must allow at least 1 unavailable pod
│   └── require-resource-requests-limits.rego
│
├── governance/
│   ├── require-required-labels.rego        # app + team + env labels mandatory
│   ├── restrict-default-namespace.rego     # Workloads must not use default namespace
│   ├── require-namespace-owner-label.rego  # Namespace must declare team + env
│   ├── require-ingress-tls.rego            # All Ingress must configure TLS
│   └── restrict-rbac-wildcards.rego        # ClusterRoles must not use wildcard verbs
│
└── README.md
```

---

## Policy–OPA Gatekeeper Parity

| Policy | Wiz Rule | OPA Constraint | Enforcement Layer |
|---|---|---|---|
| Disallow `:latest` tag | `security/disallow-latest-tag.rego` | `disallow-latest-tag` | Both |
| Restrict image registries | *(Wiz native rule)* | `restrict-image-registries` | OPA only |
| Block hostNetwork/PID/IPC | `security/disallow-host-namespaces.rego` | `disallow-host-namespaces` | Both |
| Block host ports | `security/disallow-host-ports.rego` | `disallow-host-ports` | Both |
| Block shareProcessNamespace | `security/disallow-share-process-namespace.rego` | `disallow-share-process-namespace` | Both |
| Block secrets in env vars | `security/disallow-secrets-from-env.rego` | `disallow-secrets-from-env` | Both |
| Block unsafe sysctls | `security/disallow-unsafe-sysctls.rego` | `disallow-unsafe-sysctls` | Both |
| Block hostPath volumes | `security/disallow-host-path.rego` | `disallow-host-path` | Both |
| Block NodePort services | `security/disallow-nodeport-services.rego` | `disallow-nodeport-services` | Both |
| Container security context | `security/require-security-context.rego` | *(via mutations)* | Both |
| Require >= 2 replicas | `ha-reliability/require-minimum-replicas.rego` | `require-minimum-replicas` | Both |
| Require liveness probe | `ha-reliability/require-liveness-probe.rego` | `require-liveness-probe` | Both |
| Require readiness probe | `ha-reliability/require-readiness-probe.rego` | `require-readiness-probe` | Both |
| PDB maxUnavailable > 0 | `ha-reliability/pdb-maxunavailable-nonzero.rego` | `pdb-maxunavailable-nonzero` | Both |
| Require resource requests/limits | `ha-reliability/require-resource-requests-limits.rego` | `require-resource-requests-limits` | Both |
| Require app/team/env labels | `governance/require-required-labels.rego` | `require-required-labels` | Both |
| Restrict default namespace | `governance/restrict-default-namespace.rego` | `restrict-default-namespace` | Both |
| Require namespace owner label | `governance/require-namespace-owner-label.rego` | `require-namespace-owner-label` | Both |
| Require Ingress TLS | `governance/require-ingress-tls.rego` | `require-ingress-tls` | Both |
| Restrict RBAC wildcards | `governance/restrict-rbac-wildcards.rego` | `restrict-rbac-wildcards` | Both |

> **Note:** `restrict-image-registries` is better handled by a Wiz-native supply chain rule that integrates with your image registry allowlist. The Rego equivalent is not included here.

---

## Rego Rule Contract

Every rule file follows this contract:

```rego
package wiz

default result := "pass"   # must be "pass" or "fail"

result := "fail" {
  # violation logic
}
```

- `input.resource` — the Kubernetes resource being evaluated
- `input.resource.kind` — resource kind (e.g. `"Deployment"`, `"Pod"`)
- `input.resource.metadata` — name, namespace, labels, annotations
- `input.resource.spec` — resource spec

---

## How to Upload Rules to Wiz

### Via the Wiz Portal

1. Navigate to **Policies → Configuration Rules**
2. Click **+ New Rule → Custom Rule**
3. Set:
   - **Name** — use the filename without `.rego` (e.g. `disallow-latest-tag`)
   - **Description** — copy from the comment block at the top of the file
   - **Severity** — as specified in the file header comment
   - **Resource Types** — as listed in the `Resources:` comment
   - **Rego** — paste the full file content
4. Click **Test Rule** against a sample resource to validate
5. Click **Save** and optionally add to a **Security Framework**

### Via Wiz CLI (`wizcli`)

```bash
# Authenticate
wizcli auth --id $WIZ_CLIENT_ID --secret $WIZ_CLIENT_SECRET

# Upload a single rule
wizcli rules create \
  --name "disallow-latest-tag" \
  --severity HIGH \
  --rego-file ./security/disallow-latest-tag.rego \
  --resource-types Pod,Deployment,StatefulSet,DaemonSet,Job,CronJob

# Upload all rules in a folder (loop example)
for f in security/*.rego ha-reliability/*.rego governance/*.rego; do
  name=$(basename "$f" .rego)
  echo "Uploading: $name"
  wizcli rules create --name "$name" --rego-file "$f"
done
```

### Via Wiz Terraform Provider

```hcl
resource "wiz_custom_configuration_rule" "disallow_latest_tag" {
  name        = "disallow-latest-tag"
  description = "Container images must reference a specific digest or version tag"
  severity    = "HIGH"
  rego        = file("${path.module}/security/disallow-latest-tag.rego")

  target_native_types = [
    "kubernetes_pod",
    "kubernetes_deployment",
    "kubernetes_stateful_set",
    "kubernetes_daemon_set",
    "kubernetes_job",
    "kubernetes_cron_job",
  ]
}
```

---

## Wiz Admission Controller Integration

The `wiz_policy.yml` in this repository configures the Wiz Admission Controller alongside the sensor and Kubernetes connector:

```yaml
wiz-admission-controller:
  enabled: true
  opaWebhook:
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values:
            - kube-system
            - kube-public
            - default
            # ... (full list in wiz_policy.yml)
```

**Key points:**

- The Wiz Admission Controller runs OPA-based admission webhooks using policies managed from the **Wiz portal** (not these local Rego files directly).
- These Rego files are for **CSPM custom configuration rules** — they run on the Wiz scanning engine against snapshots of cluster resources, not as live admission webhooks.
- For live admission enforcement, **OPA Gatekeeper** (in `kube-policy` namespace) is the enforcer. Wiz CSPM rules serve as the **audit/drift detection** layer.

### Deployment Architecture

```
┌─────────────────────────────────────────────────────┐
│                   AKS Cluster                       │
│                                                     │
│  kubectl apply → [OPA Gatekeeper Webhook]           │
│                       │ admit/deny                  │
│                       ▼                             │
│              Running Workloads                      │
│                       │                             │
│              [Wiz Sensor]  ←── continuous scan      │
│                       │                             │
└───────────────────────┼─────────────────────────────┘
                        │ reports findings
                        ▼
              ┌─────────────────┐
              │   Wiz CSPM      │
              │  Custom Rules   │  ← these Rego files
              │  (audit layer)  │
              └─────────────────┘
```

| Layer | Tool | Purpose |
|---|---|---|
| **Admission (enforce)** | OPA Gatekeeper (`kube-policy`) | Block non-compliant resources at deploy time |
| **Runtime (detect)** | Wiz Sensor | Runtime threat detection, vulnerability scanning |
| **Posture (audit)** | Wiz CSPM Custom Rules | Continuous compliance, drift detection, reporting |

---

## Severity Reference

| Severity | Used for |
|---|---|
| **Critical** | Container escape risk (hostPath, hostNamespaces, privileged) |
| **High** | Security hardening failures, missing probes, missing limits |
| **Medium** | Governance violations, label policy, namespace policy |
| **Info / Audit** | RBAC wildcards, image registry audit |

---

## Related Files

| File | Description |
|---|---|
| `../Kyverno/wiz_policy.yml` | Wiz Helm values — sensor, admission controller, connector config |
| `../OPA/templates/` | OPA Gatekeeper ConstraintTemplates (admission enforcement) |
| `../OPA/constraints/` | OPA Gatekeeper Constraint instances |
| `../OPA/mutations/` | OPA Gatekeeper mutation rules (auto-hardening) |
