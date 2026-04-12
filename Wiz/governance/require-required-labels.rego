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

_labels := input.metadata.labels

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
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.app
}

result := "fail" {
  not _in_system_ns
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.team
}

result := "fail" {
  not _in_system_ns
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  not _labels.env
}

result := "fail" {
  not _in_system_ns
  input.kind in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
  _labels.env
  not _labels.env in _allowed_envs
}

default evidence := null

evidence := {
  "message": sprintf("%v '%v' is missing required labels (app, team, env) or has an invalid env value. Allowed env values: test, dev, stg, nonprod, prod.", [input.kind, input.metadata.name]),
  "kind": input.kind,
  "name": input.metadata.name,
  "namespace": object.get(input.metadata, "namespace", ""),
  "labels": object.get(input.metadata, "labels", {}),
} {
  result == "fail"
}
