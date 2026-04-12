# Rule: Restrict Default Namespace
# Category: Governance / Namespace Hygiene
# Severity: Medium
# Description: The default namespace has no quotas, network policy, or ownership.
#              All workloads must be deployed in named, governed namespaces.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob, Service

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
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service"}
  input.metadata.namespace == "default"
}

evidence := {
  "message": sprintf("%v '%v' is deployed in the 'default' namespace. Move it to a governed namespace.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": input.metadata.namespace,
} {
  result == "fail"
}
