package k8sconfidentialcomputing

import rego.v1

import data.lib.workload

# Workloads that declare they require confidential computing must:
#   * use an approved confidential RuntimeClass (e.g. Kata with SEV-SNP, or
#     an NVIDIA confidential-computing runtime), and
#   * be pinned to nodes that advertise every required TEE label
#     (e.g. AMD SEV-SNP host + GPU in CC mode).
# The label is opt-in per workload; enforcing it for a whole tenant is done
# by also listing the label in the tenant-labels constraint.

label_key := object.get(input.parameters, "labelKey", "confidential")

label_value := object.get(input.parameters, "labelValue", "required")

obj := input.review.object

spec := workload.pod_spec(obj)

subject := sprintf("%v %q", [obj.kind, workload.object_name(obj)])

confidential if workload.pod_labels(obj)[label_key] == label_value

violation contains {"msg": msg} if {
	confidential
	rc := object.get(spec, "runtimeClassName", "<unset>")
	not rc in input.parameters.allowedRuntimeClasses
	msg := sprintf(
		"%v is labelled %v=%v but runtimeClassName %q is not one of %v",
		[subject, label_key, label_value, rc, input.parameters.allowedRuntimeClasses],
	)
}

violation contains {"msg": msg} if {
	confidential
	some req in input.parameters.nodeLabels
	not workload.node_constrained(spec, req.key, req.values)
	msg := sprintf(
		"%v is labelled %v=%v but is not pinned to nodes with %v in %v",
		[subject, label_key, label_value, req.key, req.values],
	)
}
