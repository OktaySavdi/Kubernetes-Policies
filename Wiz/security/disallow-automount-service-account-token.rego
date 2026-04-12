# Rule: Disallow Automount Service Account Token
# Category: Security / Access Control
# Severity: Medium
# Description: Service account tokens are automatically mounted into pods by default,
#              giving every pod access to the Kubernetes API. Unless explicitly required,
#              automountServiceAccountToken must be set to false to reduce the attack surface.
# Resources:   Pod, Deployment, DaemonSet, StatefulSet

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
  object.get(_pod_spec, "automountServiceAccountToken", true) != false
}

_pod_spec := input.spec {
  input.kind == "Pod"
}

_pod_spec := input.spec.template.spec {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
}

default evidence := null

evidence := {
  "message": sprintf("'%v' does not set automountServiceAccountToken to false. Service account tokens are mounted by default, granting unnecessary API access.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "automountServiceAccountToken": object.get(_pod_spec, "automountServiceAccountToken", "not set"),
} {
  result == "fail"
}
