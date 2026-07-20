use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use cardano/transaction.{OutputReference, Transaction}

validator config_holder(config_holder_key_hash: VerificationKeyHash) {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _own_ref: OutputReference,
    tx: Transaction,
  ) {
    config_holder_signed(config_holder_key_hash, tx)
  }

  else(_) {
    fail
  }
}

fn config_holder_signed(
  config_holder_key_hash: VerificationKeyHash,
  tx: Transaction,
) -> Bool {
  config_holder_signatories_include(
    config_holder_key_hash,
    tx.extra_signatories,
  )
}

fn config_holder_signatories_include(
  config_holder_key_hash: VerificationKeyHash,
  signatories: List<VerificationKeyHash>,
) -> Bool {
  list.has(signatories, config_holder_key_hash)
}

test config_holder_accepts_configured_signer() {
  let signer = #"11111111111111111111111111111111111111111111111111111111"

  config_holder_signatories_include(signer, [signer])
}

test config_holder_rejects_missing_configured_signer() {
  let signer = #"11111111111111111111111111111111111111111111111111111111"
  let other = #"22222222222222222222222222222222222222222222222222222222"

  !config_holder_signatories_include(signer, [other])
}
