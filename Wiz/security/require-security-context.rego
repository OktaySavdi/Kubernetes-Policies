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

package wiz

default result := "pass"

result := "fail" {
  some container in _all_containers
  object.get(container.securityContext, "allowPrivilegeEscalation", true) == true
}

result := "fail" {
  some container in _all_containers
  container.securityContext.privileged == true
}

result := "fail" {
  some container in _all_containers
  object.get(container.securityContext, "readOnlyRootFilesystem", false) == false
}

result := "fail" {
  object.get(_pod_spec.securityContext, "runAsNonRoot", false) == false
  not _any_container_non_root
}

result := "fail" {
  some container in _all_containers
  caps := object.get(container.securityContext, "capabilities", {})
  not "ALL" in object.get(caps, "drop", [])
}

result := "fail" {
  seccomp := object.get(_pod_spec.securityContext, "seccompProfile", {})
  seccomp != {}
  not seccomp.type in {"RuntimeDefault", "Localhost"}
}

_any_container_non_root {
  some container in _all_containers
  container.securityContext.runAsNonRoot == true
}

_pod_spec := input.resource.spec {
  input.resource.kind == "Pod"
}

_pod_spec := input.resource.spec.template.spec {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_pod_spec := input.resource.spec.jobTemplate.spec.template.spec {
  input.resource.kind == "CronJob"
}

_all_containers := array.concat(
  object.get(_pod_spec, "containers", []),
  object.get(_pod_spec, "initContainers", [])
)
