# Single-Pod worker networking

The guest and control-plane services use the same release binary. Only the
control-plane service watches the cluster. The guest has no prefix pool,
instance credential, metadata dependency or cluster-wide Pod reader. Use
these modes only with the managed Sandbox scheduler and the routed host
datapath. The ordinary node add-on continues to run install, ipamd and policy.

## Control-plane member

Run one instance on each private member. The member must see the original
Node source address. Permit TCP 9457 from worker addresses on the private
network only. Do not publish this listener on the public API or use an
intermediary that rewrites the source address.

```sh
ezgh-vpc-cni policy-server \
  -listen :9457 \
  -kubeconfig /etc/ezgh/kubeconfig/ezgh-sandbox-policy.conf \
  -ca-file /etc/kubernetes/pki/ca.crt \
  -cert-file /etc/kubernetes/pki/sandbox-policy-serving.crt \
  -key-file /etc/kubernetes/pki/sandbox-policy-serving.key
```

Use a dedicated kubeconfig with get, list and watch on core Pods, Namespaces,
Nodes and networking.k8s.io NetworkPolicies. The serving certificate must
cover the private cluster hostname. Use file-backed credentials for rotation.
A new handshake reads the current certificate pair. The cluster CA is read at
startup.

The server accepts only a cluster-CA-verified client with the exact
`system:node:sbx-<suffix>` name and `system:nodes` organization, coming
from a leased Node address. Before the first snapshot it checks the actual
Node, Pod and namespace against the protected reservation, including both
UIDs, the namespace UID, profile, attempt and all four addresses. The
scheduler's admission guard owns the stamps and prevents user changes.
The Pod must already be scheduled to the reserved Node. Its status can
still be empty. A live policy list must agree with the synchronized watch
for that namespace.

Only the effective grants for this Pod cross the TLS stream. Selectors,
workload specs, peer names and nft command text stay off the wire. The
guest validates typed addresses, CIDRs, exceptions, protocols, port ranges
and resolved named ports, then renders the same policy chains as an ordinary
node. The selector and named-port logic is shared.

## Guest supervisor

1. Configure the assigned Node addresses, on-link gateways and private
   resolver. Enable IPv4 and IPv6 forwarding. Keep both Node and Pod source
   checks, VPC isolation, egress enforcement and lease retirement on the host.
2. Run dual-stack kube-proxy in nftables mode with the `ezp` local interface
   prefix, primary NodePort addresses and healthz on `127.0.0.1:10256`. Use
   its separate restricted client identity.
3. Install the binary in `/opt/cni/bin`. Write the fixed configuration to
   `/run/ezgh-vpc-cni/guest.json` on tmpfs, mode 0600 in a root-only directory.
   Point the TLS paths at the cluster CA and rotating kubelet client pair.
   The supervisor supplies the values from the authenticated boot grant.
4. Start `/opt/cni/bin/ezgh-vpc-cni guest -config /run/ezgh-vpc-cni/guest.json`
   as root. The service creates its root-only socket and publishes the sole
   guest conflist at `/etc/cni/net.d/10-ezgh-vpc-cni.conflist` after installing
   the initial closed gate. The runtime can now become network-ready before
   scheduling. The supervisor must separately enforce activation for the
   exact Pod UID.
5. When `podIdentity` is true, run the guest Pod Identity agent with that
   Pod's UID and IPv4 address. The CNI adds the helper address and permits
   only this Pod to reach `169.254.170.23:80`.

The following boot configuration uses illustrative identifiers and addresses.

```json
{
  "nodeName": "sbx-a1b2c3d4e5f6",
  "nodeUid": "61ac8b7b-bce2-423f-85af-90ace62635f2",
  "namespace": "work",
  "podName": "api",
  "podUid": "54729155-a7ed-496d-8def-ff57211e58a1",
  "attempt": 1,
  "nodeIpv4": "10.240.1.16",
  "nodeIpv6": "fdcc:1:2:1:c4a4::16",
  "podIpv4": "10.240.1.17",
  "podIpv6": "fdcc:1:2:1:c4a4::17",
  "mtu": 1500,
  "endpoint": "https://private.example.invalid",
  "caFile": "/run/worker/ca.crt",
  "certFile": "/run/worker/client.crt",
  "keyFile": "/run/worker/client.key",
  "podIdentity": true
}
```

## Lifecycle and failure handling

ADD requires the Pod UID, namespace and name from the runtime and a single
`eth0`. The service serializes wiring, policy and cleanup. It uses the same
routed veth, /32, /128, route rules and gateways as the ordinary plugin.
There is no guest masquerade or portmap chain. NodePorts are blocked before
DNAT. The gate permits local probes and IPv6 neighbor discovery, denies
workload access to management endpoints and filters metadata after Service
translation.

ADD waits for a healthy proxy, both families' Service dispatch chains and a
fresh policy snapshot before opening the veth. Policy and gate replacement
are one nftables transaction. The first snapshot uses the reserved Pod
addresses so ADD never waits for its own Pod IP status update.

A stream starts at sequence 1. Changes are complete replacements, with a
heartbeat every 15 seconds. On interruption or a gap the worker keeps the
last applied kernel policy and requests a fresh snapshot. Reconnects also
pick up client certificate rotation. An explicit revocation, an encoded
record over 8 MiB or a failed policy installation closes the gate. If even
the closed gate cannot be installed, the daemon attempts to disconnect
the veth and retains ownership for cleanup.

A tmpfs checkpoint tracks the active runtime sandbox. A delayed DEL for an
older container cannot remove a replacement's routes. An interrupted DEL
is completed on daemon restart. A local DEL releases only the attachment.
The external address lease remains under the host and regional controllers
until their independent withdrawal and retirement checks finish.
