# Rule: Require Default Proc Mount Type
# Category: Security / Container Hardening
# Severity: Medium
# Description: The procMount field controls access to /proc in containers. Only the
#              Default mount type is allowed. Unmasked proc mount exposes sensitive
#              kernel information and violates PSS Baseline.
# Resources:   Pod, Deployment, DaemonSet, StatefulSet, Job, CronJob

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
  some container in _all_containers
  pm := object.get(object.get(container, "securityContext", {}), "procMount", "Default")
  pm != "Default"
}

_pod_spec := input.spec {
  input.kind == "Pod"
}

_pod_spec := input.spec.template.spec {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.spec.jobTemplate.spec.template.spec {
  input.kind == "CronJob"
}

_all_containers := array.concat(
  array.concat(
    object.get(_pod_spec, "containers", []),
    object.get(_pod_spec, "initContainers", [])
  ),
  object.get(_pod_spec, "ephemeralContainers", [])
)

default evidence := null

evidence := {
  "message": sprintf("'%v' has containers with a non-Default procMount. Set procMount to Default or omit the field.", [input.metadata.name]),
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
