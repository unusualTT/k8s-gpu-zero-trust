package k8stenantlabels

import rego.v1

import data.lib.workload

# Required tenant metadata for cost attribution, data classification and
# audit trails. For workload controllers the Pod template is checked, because
# that is the metadata the running Pods (and their telemetry) will carry.
#
# Optionally (matchNamespaceTenant: true) the tenant label must equal the
# tenant label of the namespace, so a workload cannot claim another tenant.

obj := input.review.object

subject := sprintf("%v %q", [obj.kind, workload.object_name(obj)])

tenant_label := object.get(input.parameters, "tenantLabel", "tenant")

target_labels := workload.pod_labels(obj)

target_labels := object.get(obj, ["metadata", "labels"], {}) if not workload.pod_spec(obj)

target_annotations := workload.pod_annotations(obj)

target_annotations := object.get(obj, ["metadata", "annotations"], {}) if not workload.pod_spec(obj)

violation contains {"msg": msg} if {
	some req in input.parameters.labels
	not target_labels[req.key]
	msg := sprintf("%v must carry label %q", [subject, req.key])
}

violation contains {"msg": msg} if {
	some req in input.parameters.labels
	value := target_labels[req.key]
	allowed := object.get(req, "allowedValues", [])
	count(allowed) > 0
	not value in allowed
	msg := sprintf("%v: label %v=%q is not one of %v", [subject, req.key, value, allowed])
}

violation contains {"msg": msg} if {
	some key in object.get(input.parameters, "annotations", [])
	not target_annotations[key]
	msg := sprintf("%v must carry annotation %q", [subject, key])
}

violation contains {"msg": msg} if {
	input.parameters.matchNamespaceTenant == true
	ns := workload.namespace_name(input.review)
	ns_tenant := data.inventory.cluster.v1.Namespace[ns].metadata.labels[tenant_label]
	value := object.get(target_labels, tenant_label, "<unset>")
	value != ns_tenant
	msg := sprintf("%v: label %v=%q does not match namespace %q tenant %q", [subject, tenant_label, value, ns, ns_tenant])
}
