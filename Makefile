KIND_CLUSTER_NAME ?=
KUBECTL_CONTEXT = kind-$(KIND_CLUSTER_NAME)
NAMESPACE := kube-system
DAEMONSET := cilium-conntrack-parser

.PHONY: deploy
deploy:
	@if [ -z "$(KIND_CLUSTER_NAME)" ]; then \
		echo "usage: make deploy KIND_CLUSTER_NAME=<kind-cluster-name>" >&2; \
		exit 2; \
	fi
	@if ! kind get clusters | grep -Fxq "$(KIND_CLUSTER_NAME)"; then \
		echo "kind cluster '$(KIND_CLUSTER_NAME)' was not found" >&2; \
		exit 2; \
	fi
	docker build -t cilium-conntrack-parser:dev .
	kind load docker-image cilium-conntrack-parser:dev --name "$(KIND_CLUSTER_NAME)"
	kubectl --context "$(KUBECTL_CONTEXT)" apply -f deploy/daemonset.yaml
	kubectl --context "$(KUBECTL_CONTEXT)" rollout restart daemonset/$(DAEMONSET) -n $(NAMESPACE)
	kubectl --context "$(KUBECTL_CONTEXT)" rollout status daemonset/$(DAEMONSET) -n $(NAMESPACE) --timeout=120s
