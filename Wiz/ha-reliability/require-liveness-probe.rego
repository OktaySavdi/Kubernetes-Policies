# Rule: Require Liveness Probe
# Category: High Availability / Reliability
# Severity: Medium
# Description: All containers must define a livenessProbe so Kubernetes can detect
#              and automatically restart deadlocked or stuck processes.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet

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
  some container in _containers
  not container.livenessProbe
}

_containers := input.spec.containers {
  input.kind == "Pod"
}

_containers := input.spec.template.spec.containers {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has containers without a livenessProbe. All containers must define a liveness probe so Kubernetes can restart deadlocked processes.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
