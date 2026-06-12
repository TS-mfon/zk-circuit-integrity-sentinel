# ZK Circuit Integrity Sentinel

Protocol-grade Drosera trap for verifier substitution, code/hash changes, verification-key or circuit mismatch, domain replay risk, nullifier replay, root rollback, proof-acceptance spikes, and pause bypass.

## Safety design

- Fixed three-sample window with strict newest-to-oldest ordering.
- Fixed-size manual decoder; arbitrary malformed samples cannot revert evaluation.
- Explicit degraded-read alerts; failed reads never become healthy defaults or response incidents.
- Only critical integrity reasons reach `shouldRespond`.
- Idempotent response validates invariant, environment, target, actionable reason, and target code.
- Containment pauses proof submissions, freezes verifier updates, and verifies both states.

## Limits

This detects state visible through the trusted adapter. It cannot prevent a fully atomic exploit before the first observable state transition. The adapter and emergency authorization are part of the trust boundary.

## Detection and response boundary

The sentinel responds to verifier replacement, verifier code-hash mismatch, circuit or verification-key mismatch, domain mismatch, nullifier-accounting failure, root rollback, abnormal proof velocity, and proof acceptance while paused. Malformed windows and failed configuration reads are alert-only.

The adapter exposes expected verifier configuration and live protocol state. Expected-configuration calls are performed with bounded `staticcall` reads; a reverting adapter becomes an operational alert and cannot accidentally trigger containment.

## Deployment checklist

- Deploy a protocol-specific adapter with bounded reads.
- Configure the response as an authorized proof-pause and verifier-freeze caller.
- Replace `REPLACE_RESPONSE` in `drosera.toml`.
- Keep `block_sample_size = 3`.
- Verify the protocol rejects proof submission after response execution.
- Verify verifier updates cannot resume without governance recovery.

## Verification

```bash
forge test
forge test --fuzz-runs 5000
forge build --sizes
```
