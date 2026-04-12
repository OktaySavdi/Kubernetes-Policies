# Rule: Disallow NodePort Services
# Category: Security / Network
# Severity: High
# Description: NodePort services bind directly to node IPs on high-numbered ports,
#              bypassing Ingress controllers and WAF. All external traffic must flow
#              through Ingress/LoadBalancer with proper TLS and WAF inspection.
# Resources:   Service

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
  input.kind == "Service"
  input.spec.type == "NodePort"
}

result := "fail" {
  not _in_system_ns
  input.kind == "Service"
  some port in object.get(input.spec, "ports", [])
  port.nodePort > 0
}

default evidence := null

evidence := {
  "message": sprintf("Service '%v' uses NodePort type or a nodePort binding. Use ClusterIP with Ingress for external access.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "type": object.get(input.spec, "type", "ClusterIP"),
} {
  result == "fail"
}
