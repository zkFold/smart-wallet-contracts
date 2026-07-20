# Relay Gas Estimates

Date: 2026-06-01

This report records the gas-unit estimates used to configure sender-funded relay-fee budgets. The relevant value is the backend-buffered transaction gas, not the refund-adjusted `forge snapshot` gas number.

Benchmark command:

```sh
forge test --root evm --deny warnings --match-contract EmailEscrowGasBenchmarkTest -vvvv
```

The benchmark creates real escrow cells and verifies real cell-bound sigma proofs generated from `test-vectors/sigma-valid.json`. The transaction gas estimate is:

```text
transactionGasUnits = 21_000 + calldataGas + measuredClaimExecutionGas
backendBufferedGasUnits = transactionGasUnits * 120% + 21_000
```

## Claim Estimates

| Path                  | Claim count | Transaction gas units | Backend buffered gas units | Per-cell buffered gas units | Calldata bytes |
| --------------------- | ----------: | --------------------: | -------------------------: | --------------------------: | -------------: |
| claim native cells    |           1 |               605,675 |                    747,810 |                     747,810 |          5,220 |
| claim ERC-20 cells    |           1 |               600,702 |                    741,842 |                     741,842 |          5,220 |
| claim native cells    |           2 |               913,609 |                  1,117,330 |                     558,665 |          9,444 |
| claim ERC-20 cells    |           2 |               909,340 |                  1,112,208 |                     556,104 |          9,444 |
| claim native cells    |           5 |             1,855,006 |                  2,247,007 |                     449,402 |         22,116 |
| claim ERC-20 cells    |           5 |             1,853,368 |                  2,245,041 |                     449,009 |         22,116 |

## Relay Budget Config

`SMART_WALLET_EVM_RELAY_FEE_ESTIMATE_GAS_UNITS` is a per-cell budget input. It should be set from the maximum per-cell buffered benchmark. The measured maximum is the one-cell native claim at `747,810` gas units, so the rounded config value is:

```text
SMART_WALLET_EVM_RELAY_FEE_ESTIMATE_GAS_UNITS=750000
```

The configured multiplier remains responsible for operator margin and gas-price movement between send and claim. With the current multiplier value of `20000`, the sender-funded budget is based on `1,500,000` gas units per cell at the current send-time gas price.
