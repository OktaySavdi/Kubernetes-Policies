# Rule: Require Security Context Best Practices
# Category: Security / Container Hardening
# Severity: High
# Description: Containers must follow security hardening best practices:
#              - allowPrivilegeEscalation must be false
#              - privileged must not be true
#              - readOnlyRootFilesystem must be true
#              - runAsNonRoot must be true
#              - capabilities.drop must include ALL
#              - seccompProfile.type must be RuntimeDefault or Localhost
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob
# Coverage:    containers, initContainers, ephemeralContainers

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
  object.get(container.securityContext, "allowPrivilegeEscalation", true) == true
}

result := "fail" {
  not _in_system_ns
  some container in _all_containers
  container.securityContext.privileged == true
}

result := "fail" {
  not _in_system_ns
  some container in _all_containers
  object.get(container.securityContext, "readOnlyRootFilesystem", false) == false
}

result := "fail" {
  not _in_system_ns
  object.get(_pod_spec.securityContext, "runAsNonRoot", false) == false
  not _any_container_non_root
}

result := "fail" {
  not _in_system_ns
  some container in _all_containers
  caps := object.get(container.securityContext, "capabilities", {})
  not "ALL" in object.get(caps, "drop", [])
}

result := "fail" {
  not _in_system_ns
  seccomp := object.get(_pod_spec.securityContext, "seccompProfile", {})
  seccomp != {}
  not seccomp.type in {"RuntimeDefault", "Localhost"}
}

_any_container_non_root {
  some container in _all_containers
  container.securityContext.runAsNonRoot == true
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

_violations[msg] {
  some container in _all_containers
  object.get(container.securityContext, "allowPrivilegeEscalation", true) == true
  msg := sprintf("container '%v': allowPrivilegeEscalation is not set to false", [container.name])
}

_violations[msg] {
  some container in _all_containers
  container.securityContext.privileged == true
  msg := sprintf("container '%v': privileged is true", [container.name])
}

_violations[msg] {
  some container in _all_containers
  object.get(container.securityContext, "readOnlyRootFilesystem", false) == false
  msg := sprintf("container '%v': readOnlyRootFilesystem is not set to true", [container.name])
}

_violations[msg] {
  object.get(_pod_spec.securityContext, "runAsNonRoot", false) == false
  not _any_container_non_root
  msg := "pod securityContext: runAsNonRoot is not set to true"
}

_violations[msg] {
  some container in _all_containers
  caps := object.get(container.securityContext, "capabilities", {})
  not "ALL" in object.get(caps, "drop", [])
  msg := sprintf("container '%v': capabilities.drop does not include ALL", [container.name])
}

_violations[msg] {
  seccomp := object.get(_pod_spec.securityContext, "seccompProfile", {})
  seccomp != {}
  not seccomp.type in {"RuntimeDefault", "Localhost"}
  msg := sprintf("pod securityContext: seccompProfile.type '%v' is not RuntimeDefault or Localhost", [seccomp.type])
}

evidence := {
  "message": sprintf("%v '%v' has security context violations.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "violations": _violations,
} {
  result == "fail"
}
