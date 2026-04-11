# Rule: Disallow Latest Tag
# Category: Security / Supply Chain
# Severity: High
# Description: Container images must reference a specific digest or version tag.
#              Using :latest is non-deterministic and risks unintended upgrades.
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

default result := "pass"

import future.keywords.in

result := "fail" {
  some container in _all_containers
  _uses_latest_tag(container.image)
}

_uses_latest_tag(image) {
  endswith(image, ":latest")
}

_uses_latest_tag(image) {
  not contains(image, ":")
}

_all_containers := array.concat(
  object.get(input.resource.spec.template.spec, "containers", []),
  object.get(input.resource.spec.template.spec, "initContainers", [])
) {
  input.resource.kind in {"Deployment", "StatefulSet", "DaemonSet"}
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

_all_containers := array.concat(
  object.get(input.resource.spec.template.spec, "containers", []),
  object.get(input.resource.spec.template.spec, "initContainers", [])
) {
  input.resource.kind == "Job"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' uses a container image with :latest or no tag. Pin all images to a specific version or digest.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
} {
  result == "fail"
}
