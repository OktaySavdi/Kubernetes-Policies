# Rule: Require Ingress TLS
# Category: Governance / Security
# Severity: High
# Description: All Ingress resources must configure TLS termination. Plain HTTP
#              connections expose data in transit and fail compliance requirements.
# Resources:   Ingress

package wiz

import future.keywords.in

default result := "pass"

default evidence := null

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
  input.kind == "Ingress"
  count(object.get(input.spec, "tls", [])) == 0
}

result := "fail" {
  not _in_system_ns
  input.kind == "Ingress"
  some tls in input.spec.tls
  not tls.secretName
}

evidence := {
  "message": sprintf("Ingress '%v' does not configure TLS or is missing a secretName. All Ingress resources must terminate TLS.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "tlsEntries": object.get(input.spec, "tls", []),
} {
  result == "fail"
}
