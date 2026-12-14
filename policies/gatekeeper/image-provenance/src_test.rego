package k8simageprovenance_test

import rego.v1

import data.k8simageprovenance

digest := "sha256:3f1c2b9a8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615e4d3"

params := {"allowedRegistries": ["registry.example.eu/inference", "ghcr.io/example-org/"]}

pod(images) := {"kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": sprintf("c%d", [i]), "image": img} | some i, img in images]}}

violations(obj) := v if {
	v := k8simageprovenance.violation with input as {"review": {"object": obj}, "parameters": params}
}

has_msg(v, fragment) if {
	some x in v
	contains(x.msg, fragment)
}

test_allows_allowlisted_digest_image if {
	count(violations(pod([concat("@", ["registry.example.eu/inference/vllm", digest])]))) == 0
}

test_allows_tag_plus_digest if {
	count(violations(pod([concat("@", ["ghcr.io/example-org/server:1.4.0", digest])]))) == 0
}

test_denies_tag_only if {
	v := violations(pod(["registry.example.eu/inference/vllm:0.6.3"]))
	count(v) == 1
	has_msg(v, "must be pinned by sha256 digest")
}

test_denies_latest_implicit if {
	has_msg(violations(pod(["registry.example.eu/inference/vllm"])), "must be pinned")
}

test_denies_unlisted_registry if {
	v := violations(pod([concat("@", ["docker.io/library/nginx", digest])]))
	count(v) == 1
	has_msg(v, "not from an allowed registry")
}

test_denies_registry_prefix_confusion if {
	has_msg(violations(pod([concat("@", ["registry.example.eu.attacker.io/inference/vllm", digest])])), "not from an allowed registry")
	has_msg(violations(pod([concat("@", ["registry.example.eu/inference-evil/vllm", digest])])), "not from an allowed registry")
}

test_denies_short_digest if {
	has_msg(violations(pod(["registry.example.eu/inference/vllm@sha256:abc123"])), "must be pinned")
}

test_checks_every_container if {
	good := concat("@", ["registry.example.eu/inference/vllm", digest])
	v := violations(pod([good, "busybox:latest"]))
	count(v) == 2
}

test_checks_init_containers_in_statefulset if {
	good := concat("@", ["registry.example.eu/inference/vllm", digest])
	s := {"kind": "StatefulSet", "metadata": {"name": "s"}, "spec": {"template": {"spec": {
		"initContainers": [{"name": "dl", "image": "curlimages/curl:8.10.1"}],
		"containers": [{"name": "srv", "image": good}],
	}}}}
	v := violations(s)
	count(v) == 2
	has_msg(v, "container \"dl\"")
}
