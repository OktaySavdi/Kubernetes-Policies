# Rule: Disallow Secrets from Environment Variables
# Category: Security / Secrets Management
# Severity: High
# Description: Secrets referenced via env[].valueFrom.secretKeyRef or envFrom[].secretRef
#              are visible in pod specs, process listings, and logs. Mount secrets as
#              volumes with projected volumes or use an external secrets manager instead.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

result := "fail" {
  some container in _all_containers
  some env in object.get(container, "env", [])
  env.valueFrom.secretKeyRef
}

result := "fail" {
  some container in _all_containers
  object.get(container, "envFrom", []) != []
  some envFrom in container.envFrom
  envFrom.secretRef
}

_all_containers := array.concat(
  object.get(input.resource.spec.template.spec, "containers", []),
  object.get(input.resource.spec.template.spec, "initContainers", [])
) {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

_all_containers := array.concat(
  object.get(input.resource.spec, "containers", []),
  object.get(input.resource.spec, "initContainers", [])
) {
  input.resource.kind == "Pod"
}

_all_containers := array.concat(
  object.get(input.resource.spec.jobTemplate.spec.template.spec, "containers", []),
  object.get(input.resource.spec.jobTemplate.spec.template.spec, "initContainers", [])
) {
  input.resource.kind == "CronJob"
}
