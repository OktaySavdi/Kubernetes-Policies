# Rule: Require Minimum Replicas
# Category: High Availability
# Severity: Medium
# Description: Deployments and StatefulSets must run at least 2 replicas to ensure
#              availability during node failures and rolling updates.
#              Opt out by setting label: ha-exempt=true on the resource.
# Resources:   Deployment, StatefulSet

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
  input.kind in {"Deployment", "StatefulSet"}
  object.get(input.metadata.labels, "ha-exempt", "false") != "true"
  input.spec.replicas < 2
}

result := "fail" {
  not _in_system_ns
  input.kind in {"Deployment", "StatefulSet"}
  object.get(input.metadata.labels, "ha-exempt", "false") != "true"
  not input.spec.replicas
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has fewer than 2 replicas. Set spec.replicas >= 2 or add the label ha-exempt=true to opt out.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "replicas": object.get(input.spec, "replicas", 0),
} {
  result == "fail"
}
