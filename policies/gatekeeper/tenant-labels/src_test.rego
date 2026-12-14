package k8stenantlabels_test

import rego.v1

import data.k8stenantlabels

params := {
	"labels": [
		{"key": "tenant"},
		{"key": "cost-center"},
		{"key": "data-classification", "allowedValues": ["public", "internal", "confidential", "restricted"]},
	],
	"annotations": ["owner"],
	"matchNamespaceTenant": true,
}

inventory := {"cluster": {"v1": {"Namespace": {"tenant-a": {"metadata": {"labels": {"tenant": "tenant-a"}}}}}}}

good_labels := {"tenant": "tenant-a", "cost-center": "cc-1234", "data-classification": "confidential"}

good_annotations := {"owner": "ml-platform@example.eu"}

pod(labels, annotations) := {"kind": "Pod", "metadata": {"name": "p", "namespace": "tenant-a", "labels": labels, "annotations": annotations}, "spec": {"containers": []}}

violations(obj) := v if {
	v := k8stenantlabels.violation with input as {"review": {"object": obj}, "parameters": params}
		with data.inventory as inventory
}

has_msg(v, fragment) if {
	some x in v
	contains(x.msg, fragment)
}

test_allows_fully_labelled_pod if {
	count(violations(pod(good_labels, good_annotations))) == 0
}

test_denies_each_missing_label if {
	every key in ["tenant", "cost-center", "data-classification"] {
		has_msg(violations(pod(object.remove(good_labels, [key]), good_annotations)), sprintf("must carry label %q", [key]))
	}
}

test_denies_unknown_classification if {
	v := violations(pod(object.union(good_labels, {"data-classification": "secret-ish"}), good_annotations))
	count(v) == 1
	has_msg(v, "is not one of")
}

test_denies_missing_annotation if {
	v := violations(pod(good_labels, {}))
	count(v) == 1
	has_msg(v, "annotation \"owner\"")
}

test_denies_tenant_spoofing if {
	v := violations(pod(object.union(good_labels, {"tenant": "tenant-b"}), good_annotations))
	count(v) == 1
	has_msg(v, "does not match namespace")
}

test_namespace_match_skipped_when_disabled if {
	p := object.union(params, {"matchNamespaceTenant": false})
	obj := pod(object.union(good_labels, {"tenant": "tenant-b"}), good_annotations)
	v := k8stenantlabels.violation with input as {"review": {"object": obj}, "parameters": p}
		with data.inventory as inventory
	count(v) == 0
}

test_checks_deployment_pod_template if {
	d := {"kind": "Deployment", "metadata": {"name": "d", "namespace": "tenant-a", "labels": good_labels, "annotations": good_annotations}, "spec": {"template": {"metadata": {"labels": {"app": "x"}}, "spec": {"containers": []}}}}
	v := violations(d)
	has_msg(v, "must carry label \"tenant\"")
	has_msg(v, "annotation \"owner\"")
}

test_checks_pvc_metadata if {
	p := {"kind": "PersistentVolumeClaim", "metadata": {"name": "c", "namespace": "tenant-a", "labels": good_labels, "annotations": good_annotations}, "spec": {}}
	count(violations(p)) == 0
}
