# Rule: Require Resource Requests and Limits
# Category: High Availability / Reliability
# Severity: High
# Description: Every container must declare CPU and memory requests (for scheduling)
#              and a memory limit (to prevent OOMKilled cascades). CPU limits are
#              intentionally NOT required to avoid CPU throttling.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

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
  _missing_requests_or_limits(container)
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).requests.cpu
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).requests.memory
}

_missing_requests_or_limits(container) {
  not object.get(container, "resources", {}).limits.memory
}

_all_containers := array.concat(
  object.get(input.spec.template.spec, "containers", []),
  object.get(input.spec.template.spec, "initContainers", [])
) {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_all_containers := array.concat(
  object.get(input.spec, "containers", []),
  object.get(input.spec, "initContainers", [])
) {
  input.kind == "Pod"
}

_all_containers := array.concat(
  object.get(input.spec.jobTemplate.spec.template.spec, "containers", []),
  object.get(input.spec.jobTemplate.spec.template.spec, "initContainers", [])
) {
  input.kind == "CronJob"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' has containers missing CPU/memory requests or a memory limit. Define resources.requests.cpu, resources.requests.memory, and resources.limits.memory for every container.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
} {
  result == "fail"
}
