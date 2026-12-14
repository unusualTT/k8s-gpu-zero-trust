package k8sgputenantnamespace

import rego.v1

import data.lib.workload

# GPU workloads may only be created in namespaces that are labelled as a
# tenant and carry an approved GPU quota class. Namespace labels are read from
# the Gatekeeper inventory, so Namespaces must be synced (see config.yaml).
# The check fails closed: an unknown namespace is a violation.

tenant_label := object.get(input.parameters, "tenantLabel", "tenant")

quota_class_label := object.get(input.parameters, "quotaClassLabel", "gpu-quota-class")

gpu_workload if {
	spec := workload.pod_spec(input.review.object)
	workload.requests_gpu(spec, workload.gpu_prefixes(input.parameters))
}

ns_name := workload.namespace_name(input.review)

ns_labels := object.get(data.inventory.cluster.v1.Namespace[ns_name], ["metadata", "labels"], {})

violation contains {"msg": msg} if {
	gpu_workload
	not data.inventory.cluster.v1.Namespace[ns_name]
	msg := sprintf(
		"%v %q requests GPUs but namespace %q is not known to Gatekeeper; sync Namespaces in the Gatekeeper Config",
		[input.review.object.kind, workload.object_name(input.review.object), ns_name],
	)
}

violation contains {"msg": msg} if {
	gpu_workload
	data.inventory.cluster.v1.Namespace[ns_name]
	not ns_labels[tenant_label]
	msg := sprintf(
		"%v %q requests GPUs but namespace %q is not a tenant namespace (missing label %q)",
		[input.review.object.kind, workload.object_name(input.review.object), ns_name, tenant_label],
	)
}

violation contains {"msg": msg} if {
	gpu_workload
	ns_labels[tenant_label]
	class := object.get(ns_labels, quota_class_label, "<unset>")
	not class in input.parameters.allowedQuotaClasses
	msg := sprintf(
		"%v %q requests GPUs but namespace %q has GPU quota class %q; allowed: %v",
		[input.review.object.kind, workload.object_name(input.review.object), ns_name, class, input.parameters.allowedQuotaClasses],
	)
}
