# Rule: Require Pod Anti-Affinity
# Category: High Availability
# Severity: Medium
# Description: Deployments and StatefulSets should define podAntiAffinity rules to
#              spread pod replicas across nodes or availability zones, preventing a
#              single node failure from taking down all replicas simultaneously.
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
  affinity := object.get(_pod_spec, "affinity", {})
  not affinity.podAntiAffinity
}

_pod_spec := input.spec.template.spec {
  input.kind in {"Deployment", "StatefulSet"}
}

default evidence := null

evidence := {
  "message": sprintf("'%v' does not define podAntiAffinity. Add podAntiAffinity rules to distribute pods across nodes for high availability.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
