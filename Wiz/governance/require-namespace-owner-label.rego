# Rule: Require Namespace Owner Label
# Category: Governance / Ownership
# Severity: Medium
# Description: Every namespace must declare team and env labels for ownership tracking
#              and cost allocation. Unowned namespaces cannot be governed or cleaned up.
# Resources:   Namespace

package wiz

import future.keywords.in

default result := "pass"

_allowed_envs := {"test", "dev", "stg", "nonprod", "prod"}

_system_namespaces := {
  "kube-system", "kube-public", "kube-node-lease",
  "tanzu-package-repo-global", "tanzu-system",
  "vmware-system-auth", "vmware-system-cloud-provider",
  "vmware-system-csi", "vmware-system-tmc",
  "istio-system", "istio-operator",
  "cert-manager", "ingress-nginx", "nginx-ingress",
  "argocd", "flux-system", "external-secrets",
  "monitoring", "tigera-operator", "calico-system",
  "linkerd", "metallb-system", "kubernetes-dashboard",
  "velero", "gatekeeper-system", "wiz", "kube-policy",
}

result := "fail" {
  input.resource.kind == "Namespace"
  not input.resource.metadata.name in _system_namespaces
  not input.resource.metadata.labels.team
}

result := "fail" {
  input.resource.kind == "Namespace"
  not input.resource.metadata.name in _system_namespaces
  not input.resource.metadata.labels.env
}

result := "fail" {
  input.resource.kind == "Namespace"
  not input.resource.metadata.name in _system_namespaces
  input.resource.metadata.labels.env
  not input.resource.metadata.labels.env in _allowed_envs
}

default evidence := null

evidence := {
  "message": sprintf("Namespace '%v' is missing required ownership labels (team, env) or has an invalid env value. Allowed env values: test, dev, stg, nonprod, prod.", [input.resource.metadata.name]),
  "name": input.resource.metadata.name,
  "labels": object.get(input.resource.metadata, "labels", {}),
} {
  result == "fail"
}
