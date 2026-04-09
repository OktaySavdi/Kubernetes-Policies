# OPA Gatekeeper Policy Set

Equivalent of the Kyverno policy set in `../Kyverno/`, implemented with OPA Gatekeeper.

## Folder Structure

```
OPA/
├── templates/
│   ├── 01-security-templates.yaml          # ConstraintTemplates for security policies
│   └── 02-ha-reliability-governance-templates.yaml  # All other ConstraintTemplates
├── constraints/
│   └── constraints.yaml                    # Constraint instances (scope + parameters)
└── mutations/
    └── mutations.yaml                      # Assign / AssignMetadata / ModifySet
```

## How to Deploy

```bash
# 1. Install Gatekeeper
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm install gatekeeper gatekeeper/gatekeeper -n gatekeeper-system --create-namespace \
  --set enableMutation=true

# 2. Apply ConstraintTemplates FIRST (CRDs must exist before Constraints)
kubectl apply -f templates/

# 3. Wait for templates to be ready
kubectl wait --for=condition=ready constrainttemplate --all --timeout=60s

# 4. Apply Constraints
kubectl apply -f constraints/

# 5. Apply Mutations
kubectl apply -f mutations/
```

## Policy Mapping: Kyverno → OPA Gatekeeper

### Validation Policies

| Kyverno Policy | Gatekeeper Template | Constraint | Mode |
|---|---|---|---|
| `disallow-latest-tag` | `DisallowLatestTag` | ✅ | Deny |
| `restrict-image-registries` | `RestrictImageRegistries` | ✅ | Warn (Audit) |
| `disallow-host-namespaces` | `DisallowHostNamespaces` | ✅ | Deny |
| `disallow-host-ports` | `DisallowHostPorts` | ✅ | Deny |
| `disallow-share-process-namespace` | `DisallowShareProcessNamespace` | ✅ | Deny |
| `disallow-secrets-from-env` | `DisallowSecretsFromEnv` | ✅ | Deny |
| `disallow-unsafe-sysctls` | `DisallowUnsafeSysctls` | ✅ | Deny |
| `block-pod-exec` | `BlockPodExec` | ✅ | Deny |
| `block-large-images` | `BlockLargeImages` | ✅ (needs External Data) | Deny |
| `require-minimum-replicas` | `RequireMinimumReplicas` | ✅ | Deny |
| `require-liveness-probe` | `RequireLivenessProbe` | ✅ | Deny |
| `require-readiness-probe` | `RequireReadinessProbe` | ✅ | Deny |
| `pdb-maxunavailable-nonzero` | `PdbMaxUnavailableNonZero` | ✅ | Deny |
| `require-resource-requests-limits` | `RequireResourceRequestsLimits` | ✅ | Deny |
| `require-required-labels` | `RequireRequiredLabels` | ✅ | Deny |
| `disallow-host-path` | `DisallowHostPath` | ✅ | Deny |
| `disallow-nodeport-services` | `DisallowNodePortServices` | ✅ | Deny |
| `require-ingress-tls` | `RequireIngressTLS` | ✅ | Deny |
| `require-namespace-owner-label` | `RequireNamespaceLabels` | ✅ | Deny |
| `restrict-rbac-wildcards` | `RestrictRbacWildcards` | ✅ | Warn (Audit) |

### Mutation Policies

| Kyverno Policy | Gatekeeper Resource | Status |
|---|---|---|
| `mutate-add-standard-labels` | `AssignMetadata` | ✅ |
| `mutate-add-default-resource-limits` | `Assign` (×3) | ✅ |
| `mutate-set-allow-privilege-escalation-false` | `Assign` | ✅ |
| `mutate-set-privileged-false` | `Assign` | ✅ |
| `mutate-set-readonly-root-filesystem` | `Assign` | ✅ |
| `mutate-drop-all-capabilities` | `ModifySet` | ✅ |
| `mutate-set-run-as-non-root` | `Assign` | ✅ |
| `mutate-set-seccomp-runtime-default` | `Assign` | ✅ |
| `mutate-set-automount-sa-token-false` | `Assign` | ✅ |
| `mutate-add-affinity-init` | ❌ **Not possible** | Gatekeeper cannot build complex nested objects dynamically |
| `mutate-add-node-affinity` | ❌ **Not possible** | Same limitation |
| `mutate-add-pod-anti-affinity` | ❌ **Not possible** | Same limitation |
| `create-default-pdb` (GeneratingPolicy) | ❌ **Not possible** | Gatekeeper cannot create new Kubernetes resources |

## Key Differences

| Feature | Kyverno | OPA Gatekeeper |
|---|---|---|
| Policy language | CEL / JSONPatch / ApplyConfiguration | Rego |
| Mutation | Native (MutatingPolicy) | Assign / AssignMetadata / ModifySet (stable v3.14+) |
| Resource generation | Yes (GeneratingPolicy) | No |
| Complex nested mutation | Yes (JSONPatch + dyn()) | No — static values only |
| Exceptions/exclusions | `PolicyException` CRD | `excludedNamespaces` per constraint |
| Audit mode | `validationActions: [Audit]` | `enforcementAction: warn` |
| Debug/dry-run | `kubectl kyverno apply` | `gator verify` / `gator test` |
| Image size check | Supported (CEL annotation) | Needs External Data provider |

## Enforcement Actions

Gatekeeper supports three enforcement actions:

- `deny` — blocks the request (equivalent to Kyverno `[Deny]`)
- `warn` — allows but emits a warning (equivalent to Kyverno `[Audit]`)
- `dryrun` — records violation but takes no action (audit-only)
