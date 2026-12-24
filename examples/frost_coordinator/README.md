# FROST Multi-Node Coordinator Example

A standalone MoonBit module that simulates a coordinator and independent FROST
participant nodes exchanging protocol messages. It is intentionally transport
agnostic: each round's packages are routed through per-node inboxes, so the same
message flow can be carried over HTTP, WebSocket, or any other channel.

## What it demonstrates

1. **Pedersen DKG (2-of-3)** across nodes 1..3.
2. **Proactive share refresh** across the same 3 nodes; the group public key is
   unchanged while every verifying share changes.
3. **Dynamic resharing (2-of-3 -> 3-of-5)**; the group public key is preserved
   and the new 3-of-5 quorum signs under it.
4. **Batch aggregation and randomized batch verification** of three messages
   signed by different 3-of-5 quorums.
5. **Identifiable abort** on a corrupted signature share, reporting cheater ID 3.

## Run

From this directory inside the repository checkout, the bundled `moon.work`
resolves the local `moonvoprf` module:

```sh
moon run . --target wasm
```

The example pins `CoolrfulDARkness/moonvoprf@0.5.0`. A standalone copy outside
the repository therefore requires either the published `0.5.0` package or a
`moon.work` file that lists the local `moonvoprf` checkout as a member. CI runs
this example in-repo on every push.

Expected output:

```text
=== FROST multi-node coordinator demo (ristretto255-SHA512) ===
[1] DKG 2-of-3 complete, group public key = 125c2aa16b2c1b5b99e945e2abe49aaa7805c4026bed534f0eacba07232b4b46
[2] Proactive refresh complete, group public key unchanged
[3] Resharing 2-of-3 -> 3-of-5 complete, group public key unchanged
[4] Batch aggregated and verified 3 signatures
[5] Identifiable abort detected cheater ID: 3
=== demo complete ===
```

The example depends only on the core `moonvoprf` module and adds no external
dependencies to the root module. Stage 2 asserts that the group public key is
unchanged while every verifying share changes; stage 3 asserts that resharing
preserves the group public key under the trusted old public key package.
