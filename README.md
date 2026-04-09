# Kubernetes Policies

A unified Kubernetes policy repository covering **admission enforcement**, **runtime posture**, and **cloud security** across three complementary frameworks: **Kyverno**, **OPA Gatekeeper**, and **Wiz**.

All three stacks enforce the same policy set — security hardening, high availability, reliability, and governance — at different layers of the defence-in-depth model.

---

## Repository Structure

```
kubernetes-policies/
├── Kyverno/                        # Admission enforcement (CEL — Kyverno v1.17)
│   ├── 01-security.yaml            #   9 ValidatingPolicies — image, isolation, exec
│   ├── 02-high-availability.yaml   #   3 ValidatingPolicies — replicas, PDB, affinity
│   ├── 03-reliability.yaml         #   4 ValidatingPolicies — probes, resources
│   ├── 04-governance.yaml          #   5 ValidatingPolicies — labels, namespace, RBAC
│   ├── 05-mutate.yaml              #  14 MutatingPolicies  — auto-harden all pods
│   ├── 06-exceptions.yaml          #  PolicyException — system namespace exclusions
│   ├── 06-enforcement-strategy.md  #  Rollout plan: audit → enforce
│   ├── deployment.yml              #  Test Deployment (my-app/web)
│   ├── wiz_policy.yml              #  Wiz Helm values (sensor + admission controller)
│   └── README.md
│
├── OPA/                            # Admission enforcement (Rego — Gatekeeper v3.22)
│   ├── templates/
│   │   ├── 01-security-templates.yaml             #  9 ConstraintTemplates
│   │   └── 02-ha-reliability-governance-templates.yaml  # 12 ConstraintTemplates
│   ├── constraints/
│   │   └── constraints.yaml        # 21 Constraint instances
│   ├── mutations/
│   │   └── mutations.yaml          # 14 Assign / ModifySet / AssignMetadata
│   ├── deployment.yml              # Test Deployment (my-app/web)
│   └── README.md
│
└── Wiz/                            # CSPM audit layer (Rego — Wiz Custom Rules)
    ├── security/                   #  9 rules — image, isolation, hardening
    ├── ha-reliability/             #  5 rules — replicas, probes, resources, PDB
    ├── governance/                 #  5 rules — labels, namespaces, TLS, RBAC
    └── README.md
```

---

## Defence-in-Depth Architecture

```
  Developer
     │
     │  kubectl apply
     ▼
┌─────────────────────────────────────────────────────────────┐
│                        AKS Cluster                          │
│                                                             │
│   ┌─────────────────────────────────────────────────────┐   │
│   │          Admission Webhook Layer                    │   │
│   │                                                     │   │
│   │   ┌──────────────────┐   ┌─────────────────────┐   │   │
│   │   │    Kyverno        │   │   OPA Gatekeeper    │   │   │
│   │   │  (kube-policy)   │   │   (kube-policy)     │   │   │
│   │   │                  │   │                     │   │   │
│   │   │  Mutate → auto-  │   │  Mutate → auto-     │   │   │
│   │   │  harden pods     │   │  harden pods        │   │   │
│   │   │  Validate → deny │   │  Validate → deny    │   │   │
│   │   │  violations      │   │  violations         │   │   │
│   │   └──────────────────┘   └─────────────────────┘   │   │
│   └─────────────────────────────────────────────────────┘   │
│                                                             │
│   ┌─────────────────────────────────────────────────────┐   │
│   │              Running Workloads                      │   │
│   └──────────────────────┬──────────────────────────────┘   │
│                          │                                  │
│              ┌───────────▼──────────┐                       │
│              │    Wiz Sensor        │  runtime scanning      │
│              └───────────┬──────────┘                       │
└──────────────────────────┼──────────────────────────────────┘
                           │  continuous posture reports
                           ▼
              ┌─────────────────────────┐
              │      Wiz CSPM           │
              │  Custom Config Rules    │  ← Wiz/ folder
              │  (audit + drift detect) │
              └─────────────────────────┘
```

| Layer | Tool | Namespace | Purpose |
|---|---|---|---|
| Admission — mutate | Kyverno / OPA Gatekeeper | `kube-policy` | Auto-harden every pod before it runs |
| Admission — validate | Kyverno / OPA Gatekeeper | `kube-policy` | Block violations at deploy time |
| Runtime audit | Wiz CSPM Custom Rules | n/a (Wiz cloud) | Continuous compliance, drift detection, reporting |
| Runtime threat | Wiz Sensor | `wiz` | Behavioural threat detection, vuln scanning |

---

## Policy Coverage

### Security

| Policy | Kyverno | OPA | Wiz |
|---|:---:|:---:|:---:|
| Disallow `:latest` image tag | ✅ | ✅ | ✅ |
| Restrict image registries | ✅ | ✅ | — |
| Disallow hostNetwork / hostPID / hostIPC | ✅ | ✅ | ✅ |
| Disallow host ports | ✅ | ✅ | ✅ |
| Disallow shareProcessNamespace | ✅ | ✅ | ✅ |
| Disallow secrets in env vars | ✅ | ✅ | ✅ |
| Disallow unsafe sysctls | ✅ | ✅ | ✅ |
| Block `kubectl exec` into pods | ✅ | ✅ | — |
| Block images > 2 GiB | ✅ | ✅ | — |
| Disallow hostPath volumes | ✅ | ✅ | ✅ |
| Disallow NodePort services | ✅ | ✅ | ✅ |
| Require container security context hardening | ✅ (mutate) | ✅ (mutate) | ✅ |

### High Availability

| Policy | Kyverno | OPA | Wiz |
|---|:---:|:---:|:---:|
| Require ≥ 2 replicas (`ha-exempt` label to opt out) | ✅ | ✅ | ✅ |
| Require liveness probe | ✅ | ✅ | ✅ |
| Require readiness probe | ✅ | ✅ | ✅ |
| Auto-create PDB for Deployments ≥ 2 replicas | ✅ | — | — |
| PDB `maxUnavailable` must be > 0 | ✅ | ✅ | ✅ |
| Mutate node affinity (prefer worker nodes) | ✅ | ✅ | — |
| Mutate pod anti-affinity (spread across nodes) | ✅ | ✅ | — |

### Reliability

| Policy | Kyverno | OPA | Wiz |
|---|:---:|:---:|:---:|
| Require CPU + memory requests | ✅ | ✅ | ✅ |
| Require memory limit (no CPU limit) | ✅ | ✅ | ✅ |
| Mutate default resource requests + memory limit | ✅ | ✅ | — |

### Governance

| Policy | Kyverno | OPA | Wiz |
|---|:---:|:---:|:---:|
| Require `app`, `team`, `env` labels | ✅ | ✅ | ✅ |
| Restrict default namespace | ✅ | ✅ | ✅ |
| Require namespace `team` + `env` owner labels | ✅ | ✅ | ✅ |
| Require Ingress TLS | ✅ | ✅ | ✅ |
| Restrict RBAC wildcard verbs/resources | ✅ | ✅ | ✅ |

> `—` = not applicable or handled natively by the tool

---

## Auto-Mutation Model (Kyverno & OPA)

Both frameworks implement a **mutate-first** model: mutations run before validation, so developers are **never blocked** for missing security context fields. The mutation layer silently corrects them automatically.

| Mutation | Applied to |
|---|---|
| `runAsNonRoot: true` | Pod securityContext |
| `seccompProfile.type: RuntimeDefault` | Pod securityContext |
| `allowPrivilegeEscalation: false` | Container securityContext |
| `privileged: false` | Container securityContext |
| `readOnlyRootFilesystem: true` | Container securityContext |
| `capabilities.drop: [ALL]` | Container securityContext |
| `automountServiceAccountToken: false` | Pod spec |
| Default CPU request: `100m` | Container resources |
| Default memory request: `128Mi` | Container resources |
| Default memory limit: `512Mi` | Container resources |
| Node affinity (prefer worker nodes) | Pod spec |
| Pod anti-affinity (spread across nodes) | Pod spec |
| `managed-by: gatekeeper` label | Pod metadata |

---

## System Namespace Exclusions

All policies exclude the following namespaces — platform and infrastructure components are never blocked:

```
kube-system, kube-public, default, kube-node-lease,
tanzu-package-repo-global, tanzu-system,
vmware-system-auth, vmware-system-cloud-provider, vmware-system-csi, vmware-system-tmc,
istio-system, istio-operator, cert-manager,
ingress-nginx, nginx-ingress, argocd, flux-system,
external-secrets, monitoring, tigera-operator, calico-system,
linkerd, metallb-system, kubernetes-dashboard,
velero, gatekeeper-system, wiz, kube-policy
```

In **Kyverno** this is centralised via `06-exceptions.yaml` (PolicyException).  
In **OPA Gatekeeper** each Constraint carries an inline `excludedNamespaces` list.  
In **Wiz** each rule filters by `input.resource.metadata.namespace`.

---

## Quick Start

### OPA Gatekeeper (active)

```bash
# Install Gatekeeper into kube-policy namespace
helm install gatekeeper gatekeeper/gatekeeper \
  --namespace kube-policy --create-namespace \
  --set enableMutation=true --set logMutations=true

# Apply policies
kubectl apply -f OPA/templates/
kubectl apply -f OPA/constraints/constraints.yaml
kubectl apply -f OPA/mutations/mutations.yaml

# Verify
kubectl get constrainttemplate
kubectl get constraints -A
kubectl get assign,assignmetadata,modifyset
```

### Kyverno (reference / archived)

```bash
# Install Kyverno
helm install kyverno kyverno/kyverno \
  --namespace kube-policy --create-namespace \
  --set features.policyExceptions.enabled=true

# Apply policies
kubectl apply -f Kyverno/05-mutate.yaml
kubectl apply -f Kyverno/01-security.yaml
kubectl apply -f Kyverno/02-high-availability.yaml
kubectl apply -f Kyverno/03-reliability.yaml
kubectl apply -f Kyverno/04-governance.yaml
kubectl apply -f Kyverno/06-exceptions.yaml
```

### Wiz Custom Rules

Upload each `.rego` file via:
- **Wiz Portal** → Policies → Configuration Rules → New Rule → Custom Rule
- **`wizcli`** → `wizcli rules create --rego-file <file>`
- **Terraform** → `wiz_custom_configuration_rule` resource

See [Wiz/README.md](Wiz/README.md) for full upload instructions.

---

## Per-Engine Documentation

| Engine | README |
|---|---|
| OPA Gatekeeper | [OPA/README.md](OPA/README.md) |
| Wiz Custom Rules | [Wiz/README.md](Wiz/README.md) |
| Kyverno (reference) | [Kyverno/README.md](Kyverno/README.md) |

---

## Technology Stack

| Component | Version | Notes |
|---|---|---|
| Kubernetes | v1.33.2 | AKS — `azgwc-aks-devops-prod-01` |
| OPA Gatekeeper | v3.22 | Helm-managed, `kube-policy` namespace |
| Kyverno | v1.17 | Reference only — replaced by OPA Gatekeeper |
| Wiz Sensor | latest | Deployed via `wiz_policy.yml` Helm values |
| Wiz Admission Controller | latest | OPA-backed, namespace-selector filtered |
