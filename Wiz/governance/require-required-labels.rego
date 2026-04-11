# Rule: Require Required Labels
# Category: Governance / Ownership
# Severity: Medium
# Description: All workload resources must carry app, team, and env labels for
#              ownership tracking, cost allocation, and policy targeting.
#              Allowed env values: test, dev, stg, nonprod, prod
# Resources:   Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob

package wiz

import future.keywords.in

default result := "pass"

_allowed_envs := {"test", "dev", "stg", "nonprod", "prod"}

_labels := input.resource.metadata.labels

result := "fail" {
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.app
}

result := "fail" {
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.team
}

result := "fail" {
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.env
}

result := "fail" {
  input.resource.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  _labels.env
  not _labels.env in _allowed_envs
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' is missing required labels (app, team, env) or has an invalid env value. Allowed env values: test, dev, stg, nonprod, prod.", [input.resource.kind, input.resource.metadata.name]),
  "kind": input.resource.kind,
  "name": input.resource.metadata.name,
  "namespace": object.get(input.resource.metadata, "namespace", ""),
  "labels": object.get(input.resource.metadata, "labels", {}),
} {
  result == "fail"
}
