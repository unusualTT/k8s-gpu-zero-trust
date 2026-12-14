package k8sdataresidency

import rego.v1

import data.lib.workload

# Data residency for workloads and storage:
#   * Pods (and Pod templates) and PersistentVolumeClaims must carry a
#     residency label whose value matches an allowed region pattern.
#   * Pods must be pinned, via nodeSelector or required node affinity, to
#     nodes whose region label equals that residency value.
#   * StatefulSet volumeClaimTemplates are checked like PVCs.

residency_label := object.get(input.parameters, "residencyLabel", "data-residency")

region_key := object.get(input.parameters, "regionNodeLabel", "topology.kubernetes.io/region")

obj := input.review.object

subject := sprintf("%v %q", [obj.kind, workload.object_name(obj)])

allowed_region(value) if {
	some pattern in input.parameters.allowedRegions
	glob.match(pattern, [], value)
}

# --- labels on the object under review --------------------------------------

labels := workload.pod_labels(obj)

labels := object.get(obj, ["metadata", "labels"], {}) if obj.kind == "PersistentVolumeClaim"

violation contains {"msg": msg} if {
	not labels[residency_label]
	msg := sprintf("%v must carry label %q", [subject, residency_label])
}

violation contains {"msg": msg} if {
	value := labels[residency_label]
	not allowed_region(value)
	msg := sprintf("%v: %v=%q is not an allowed region %v", [subject, residency_label, value, input.parameters.allowedRegions])
}

# --- scheduling must match the declared residency ----------------------------

violation contains {"msg": msg} if {
	spec := workload.pod_spec(obj)
	value := labels[residency_label]
	not workload.node_constrained(spec, region_key, {value})
	msg := sprintf(
		"%v declares %v=%q but is not pinned to nodes with %v=%q (nodeSelector or required node affinity)",
		[subject, residency_label, value, region_key, value],
	)
}

# --- StatefulSet volumeClaimTemplates ---------------------------------------

violation contains {"msg": msg} if {
	obj.kind == "StatefulSet"
	some tmpl in object.get(obj, ["spec", "volumeClaimTemplates"], [])
	value := object.get(tmpl, ["metadata", "labels", residency_label], "<unset>")
	not allowed_region(value)
	msg := sprintf("%v: volumeClaimTemplate %q has %v=%q; allowed %v", [subject, tmpl.metadata.name, residency_label, value, input.parameters.allowedRegions])
}
