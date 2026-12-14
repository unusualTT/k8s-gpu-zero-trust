# Shared helpers for all ConstraintTemplates in this pack.
#
# Gatekeeper loads this file through the `libs` field of each template
# (see scripts/render_templates.py). Library packages must live under `lib.`.
package lib.workload

import rego.v1

template_kinds := {
	"Deployment",
	"StatefulSet",
	"DaemonSet",
	"ReplicaSet",
	"ReplicationController",
	"Job",
}

default_gpu_prefixes := ["nvidia.com/gpu", "nvidia.com/mig-"]

# pod_spec returns the PodSpec for Pods and the common workload controllers.
# It is undefined for any other kind.
pod_spec(obj) := obj.spec if obj.kind == "Pod"

pod_spec(obj) := obj.spec.template.spec if obj.kind in template_kinds

pod_spec(obj) := obj.spec.jobTemplate.spec.template.spec if obj.kind == "CronJob"

# pod_labels returns the labels that the resulting Pod will carry.
pod_labels(obj) := object.get(obj, ["metadata", "labels"], {}) if obj.kind == "Pod"

pod_labels(obj) := object.get(obj, ["spec", "template", "metadata", "labels"], {}) if obj.kind in template_kinds

pod_labels(obj) := object.get(obj, ["spec", "jobTemplate", "spec", "template", "metadata", "labels"], {}) if obj.kind == "CronJob"

# pod_annotations mirrors pod_labels for annotations.
pod_annotations(obj) := object.get(obj, ["metadata", "annotations"], {}) if obj.kind == "Pod"

pod_annotations(obj) := object.get(obj, ["spec", "template", "metadata", "annotations"], {}) if obj.kind in template_kinds

pod_annotations(obj) := object.get(obj, ["spec", "jobTemplate", "spec", "template", "metadata", "annotations"], {}) if obj.kind == "CronJob"

# containers returns every container, init container and ephemeral container.
containers(spec) := [c |
	some field in ["initContainers", "containers", "ephemeralContainers"]
	some c in object.get(spec, field, [])
]

gpu_prefixes(params) := object.get(params, "gpuResourcePrefixes", default_gpu_prefixes)

is_gpu_resource(name, prefixes) if {
	some p in prefixes
	startswith(name, p)
}

# requests_gpu is true when any container requests or limits a GPU resource
# with a non-zero quantity.
requests_gpu(spec, prefixes) if {
	some c in containers(spec)
	some section in ["limits", "requests"]
	some name, qty in object.get(c, ["resources", section], {})
	is_gpu_resource(name, prefixes)
	not qty in {0, "0"}
}

# namespace_name resolves the namespace of the object under review.
namespace_name(review) := n if {
	n := review.object.metadata.namespace
	n != ""
} else := review.namespace

# object_name returns a printable identifier for messages.
object_name(obj) := n if {
	n := obj.metadata.name
} else := n if {
	n := obj.metadata.generateName
} else := "<unnamed>"

# node_constrained is true when the PodSpec can only be scheduled on nodes
# whose label `key` has a value in `values`: either through nodeSelector, or
# through required node affinity where every term pins the key.
node_constrained(spec, key, values) if {
	spec.nodeSelector[key] in values
}

node_constrained(spec, key, values) if {
	terms := spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms
	count(terms) > 0
	every term in terms {
		term_pins(term, key, values)
	}
}

term_pins(term, key, values) if {
	some expr in object.get(term, "matchExpressions", [])
	expr.key == key
	expr.operator == "In"
	count(expr.values) > 0
	every v in expr.values {
		v in values
	}
}
