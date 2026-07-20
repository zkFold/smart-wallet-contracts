# Cardano Execution Budget

Date: 2026-07-14

This report records the current Aiken execution budget for the realistic
Cardano claim path. The benchmark uses the pinned experimental Aiken branch that
provides `exp_mod_integer`:

```text
aiken v1.1.23+115682a
commit 115682ae52c93f143a6c9ef667366b20c7abbd57
```

Install the temporary Aiken build as documented in
[cardano/README.md](../../cardano/README.md), then run:

```sh
pnpm run cardano:budget
```

## Contract-Level Fixture

The generated contract fixture exercises the validator `spend` path with:

- a 2048-bit RSA modulus from `test-vectors/sigma-valid.json`
- a 4096-byte sigma proof generated for the Cardano claim context
- JWT header and payload bytes from the shared synthetic compatibility vector
- configuration and audience reference inputs
- recipient payout validation
- relayer signature validation

Measured execution units:

| Test | Memory | CPU steps |
| --- | ---: | ---: |
| `full_claim_spend_accepts_synthetic_sigma_vector` | 7,621,558 | 3,260,361,266 |

Against the conservative per-transaction limits used by the script
(`14,000,000` memory, `10,000,000,000` CPU steps), the claim uses:

| Limit | Usage |
| --- | ---: |
| Memory | 54.4% |
| CPU steps | 32.6% |

This fixture is useful as a contract-level smoke test, but it is no longer the
fee benchmark: its JWT payload is much smaller than the minimal Google payload
used by the hosted frontend.

## Claim Transaction Simulation

The backend also has a full transaction simulation that builds the production
claim transaction shape and evaluates it with Aiken:

```sh
pnpm run cardano:claim-simulate
```

The simulation includes the reference-script claim path, configuration and
audience reference inputs, funded relayer compensation, and stake-bearing
Shelley addresses. It uses `test-vectors/cardano-claim-benchmark.json`, whose
426-byte decoded JWT payload mirrors the allowed minimal Google claim shape seen
in production. It covers both ADA-only and single native-asset escrows.

Current measured execution units:

| Test | Memory | CPU steps | Converged fee |
| --- | ---: | ---: | ---: |
| `cardano_claim_transaction_simulates_ada_under_protocol_limit` | 8,227,538 | 3,645,820,120 | 1,228,039 lovelace |
| `cardano_claim_transaction_simulates_native_asset_under_protocol_limit` | 8,254,074 | 3,653,473,167 | 1,231,838 lovelace |

Against the Preprod protocol limits used by the backend test parameters
(`16,500,000` memory, `10,000,000,000` CPU steps), the realistic claim uses
about 50.0% of the memory limit and 36.5% of the CPU limit. The measured fee is
below the current 1.5 ADA deployment budget.

At runtime, the first local Aiken simulation uses the current protocol maximum
transaction execution units as a probe budget, then rebuilds with the measured
execution units, recomputes the fee and signature, and submits only after the
measured units and fee converge for the final transaction.

## Claim Transaction Fee

The backend also has a deterministic transaction-shape benchmark that constructs
signed Cardano claim transactions with the production transaction builder and
the conservative claim fee benchmark budget:

```sh
pnpm run cardano:claim-fee
```

The benchmark uses the same realistic JWT shape as the transaction simulation,
a 4096-byte proof, the reference-script claim path, stake-bearing Shelley
addresses, and the backend's declared claim ex-unit estimate. Current measured
minimum fees under that declared estimate:

| Case | Serialized size | Minimum fee |
| --- | ---: | ---: |
| ADA claim | 5,930 bytes | 1,269,296 lovelace |
| Native-asset claim | 5,969 bytes | 1,271,012 lovelace |

This deterministic transaction-shape check is not a substitute for Aiken
simulation. It is intentionally kept as a fast guard for transaction-size drift;
the realistic Aiken simulation above is the source of truth for claim fee
budgeting.

The benchmark also checks a larger serialized claim shape at 6,153 bytes:

| Case | Serialized size | Minimum fee |
| --- | ---: | ---: |
| Larger declared-cost ADA claim | 6,153 bytes | 1,279,108 lovelace |
