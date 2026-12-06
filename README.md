# Cilium conntrack parser

A small Go agent that reads Cilium's pinned global conntrack eBPF maps with
[ebpf-go](https://github.com/cilium/ebpf) and logs the current flows at startup,
then newly observed flows as they appear.

## Requirements

- A Linux node running Cilium with its BPF filesystem mounted at
  `/sys/fs/bpf` and the standard global conntrack maps pinned under
  `/sys/fs/bpf/tc/globals`.
- To report nonzero `bytes` and `packets`, Cilium must have conntrack
  accounting enabled. These counters are otherwise present in the map entries
  but remain zero.
- Permission to read the pinned BPF maps. The supplied DaemonSet runs as root
  with `SYS_ADMIN` and an unconfined seccomp profile.
- Go 1.26.4 to build or run from source.
- For the kind deployment recipe: Docker, kind, kubectl, and make, plus a
  running kind cluster using Cilium.

It reads these maps when present:

- `cilium_ct4_global`
- `cilium_ct_any4_global`
- `cilium_ct6_global`
- `cilium_ct_any6_global`

By default, the maps are expected in `/sys/fs/bpf/tc/globals`. The agent scans
the maps once at startup and then once per second. It logs every current entry
on the initial scan, including entries whose counters are zero; later scans
log only newly observed entries.
`bytes` and `packets` are the cumulative values stored in Cilium's conntrack
entry.
To see nonzero counter values, enable Cilium's conntrack accounting.

```sh
go mod tidy
sudo go run . --map-dir /sys/fs/bpf/tc/globals --interval 1s
```

Example:

```text
flow direction=egress src=10.244.3.54:47294 dst=10.244.1.87:8080 protocol=6 bytes=1076343 packets=644
```

This initial version reads the standard global IPv4/IPv6 maps; it does not
include per-cluster conntrack maps.

## Deploy to a local kind cluster

Build the container image, load it into the named kind cluster, and deploy the
DaemonSet with:

```sh
make deploy KIND_CLUSTER_NAME=<kind-cluster-name>
```

For example:

```sh
make deploy KIND_CLUSTER_NAME=kind
```

The target rebuilds `cilium-conntrack-parser:dev`, loads that tag into kind,
applies [deploy/daemonset.yaml](deploy/daemonset.yaml), and restarts the DaemonSet so
nodes use the newly loaded image even when the tag is unchanged. The DaemonSet
mounts the node's `/sys/fs/bpf` read-only and needs `SYS_ADMIN` plus an
unconfined seccomp profile to open and read the pinned BPF maps. Deploy it only
to a trusted local cluster running Cilium with the standard pinned map path.
