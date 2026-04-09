# Rule: Restrict RBAC Wildcards
# Category: Governance / Security / Least Privilege
# Severity: Medium (Audit)
# Description: ClusterRoles and Roles must not use wildcard (*) verbs or resources.
#              Wildcard grants effectively give unrestricted access and violate the
#              principle of least privilege.
# Resources:   ClusterRole, Role

package wiz

import future.keywords.in

default result := "pass"

result := "fail" {
  input.resource.kind in {"ClusterRole", "Role"}
  some rule in object.get(input.resource, "rules", [])
  "*" in rule.verbs
}

result := "fail" {
  input.resource.kind in {"ClusterRole", "Role"}
  some rule in object.get(input.resource, "rules", [])
  "*" in rule.resources
}
