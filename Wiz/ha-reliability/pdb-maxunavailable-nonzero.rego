# Rule: PDB maxUnavailable Must Be Non-Zero
# Category: High Availability
# Severity: High
# Description: A PodDisruptionBudget with maxUnavailable=0 (or minAvailable equal to
#              the total replica count) blocks node drains completely, making cluster
#              maintenance impossible. maxUnavailable must be >= 1.
# Resources:   PodDisruptionBudget

package wiz

default result := "pass"

import future.keywords.in

_system_namespaces := {
  "kube-system", "kube-public", "default", "kube-node-lease",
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

_in_system_ns {
  _system_namespaces[object.get(input.metadata, "namespace", "")]
}

result := "fail" {
  not _in_system_ns
  input.spec.maxUnavailable == 0
}

result := "fail" {
  not _in_system_ns
  input.spec.maxUnavailable == "0%"
}

result := "fail" {
  not _in_system_ns
  not input.spec.maxUnavailable
  not input.spec.minAvailable
}

default evidence := null

evidence := {
  "message": sprintf("PodDisruptionBudget '%v' has maxUnavailable=0 or is missing maxUnavailable. This blocks node drains. Set maxUnavailable >= 1.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "maxUnavailable": object.get(input.spec, "maxUnavailable", "not set"),
  "minAvailable": object.get(input.spec, "minAvailable", "not set"),
} {
  result == "fail"
}
