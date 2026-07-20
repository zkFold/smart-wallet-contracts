# Cardano Contracts

This directory contains the Cardano validator workspace for Smart Wallet v2.

The current validator implements the v1 Cardano escrow baseline:

- claim authorization through authenticated configuration and audience reference
  inputs
- JWT public-field checks for `alg`, email hash, verified email, audience, and
  expiration
- cell-bound RSA sigma proof verification
- recipient payout and relayer-signature checks
- sender refund after the datum refund time
- config-holder spending gated by the configured signer
- audience-holder spending gated by the relayer signer

The RSA verifier temporarily requires an unreleased Aiken build that exposes
the `exp_mod_integer` builtin. `aiken.toml` pins the base compiler version:

```toml
compiler = "v1.1.23"
```

The `pnpm run cardano:*` commands also check the exact patched build,
`aiken v1.1.23+115682a`, before invoking Aiken with warnings denied. This
separate check is necessary because the current Aiken compiler-version warning
does not accept the unreleased `+115682a` suffix under `--deny`.

Until this support is available in an Aiken release, install the pinned build
outside the repository and put it on `PATH` as `aiken`:

```sh
rustup toolchain install 1.94.1
cargo +1.94.1 install \
  --git https://github.com/aiken-lang/aiken.git \
  --rev 115682ae52c93f143a6c9ef667366b20c7abbd57 \
  --root "$HOME/.local/aiken-expmod-115682a" \
  --locked \
  --force \
  aiken

mkdir -p "$HOME/.local/bin"
ln -sfn "$HOME/.local/aiken-expmod-115682a/bin/aiken" "$HOME/.local/bin/aiken"
aiken --version
```

Useful commands:

```sh
pnpm run cardano:test
pnpm run cardano:build
pnpm run cardano:budget
pnpm run cardano:claim-simulate
```

`pnpm run cardano:budget` generates a temporary full-claim fixture from the
synthetic compatibility vector in `test-vectors/sigma-valid.json` and reports
contract-level execution units. The current result is recorded in
[docs/gas/cardano-execution-budget.md](../../docs/gas/cardano-execution-budget.md).

`pnpm run cardano:claim-simulate` builds the backend's production Cardano claim
transaction shapes for ADA-only and native-asset escrows and evaluates them
with Aiken. This is the realistic Cardano claim fee benchmark; it uses
`test-vectors/cardano-claim-benchmark.json`, whose JWT payload mirrors the
allowed minimal Google claim shape. The backend uses the same local Aiken
evaluator before submitting a Cardano claim transaction.

Remaining integration work is deployment configuration and end-to-end testnet
validation.
