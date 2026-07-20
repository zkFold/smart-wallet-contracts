# Protocol Vectors

Golden vectors for protocol compatibility live here. They must be generated from test-only RSA keys and consumed by Rust, Solidity, backend, and frontend tests.

`sigma-valid.json` is the shared cross-stack compatibility vector.
`cardano-claim-benchmark.json` is a Cardano-only benchmark vector with the same
test-only RSA key but a larger minimal Google JWT payload shape, so the Cardano
claim simulation does not under-report base64/JWT parsing costs.

The vector generator uses monorepo-internal test fixtures. These fixtures are
not part of the public SDK runtime API.

Regenerate committed vectors with:

```sh
cargo run -p smart-wallet-test-vector-generator
```
