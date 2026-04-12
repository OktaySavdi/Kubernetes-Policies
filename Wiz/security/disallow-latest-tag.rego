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
  object.get(input.spec.template.spec, "containers", []),
  object.get(input.spec.template.spec, "initContainers", [])
) {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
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

_all_containers := array.concat(
  object.get(input.spec.template.spec, "containers", []),
  object.get(input.spec.template.spec, "initContainers", [])
) {
  input.kind == "Job"
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' uses a container image with :latest or no tag. Pin all images to a specific version or digest.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
} {
  result == "fail"
}
