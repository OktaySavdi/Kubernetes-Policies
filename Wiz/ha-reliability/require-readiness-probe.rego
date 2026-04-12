# Rule: Require Readiness Probe
# Category: High Availability / Reliability
# Severity: Medium
# Description: All containers must define a readinessProbe so Kubernetes can remove
#              unready pods from Service load balancers during startup or transient failures.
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
  not container.readinessProbe
}

_containers := input.spec.containers {
  input.kind == "Pod"
}

_containers := input.spec.template.spec.containers {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has containers without a readinessProbe. All containers must define a readiness probe so unready pods are removed from load balancers.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
