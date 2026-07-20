use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/primitive/bytearray
use cardano/transaction.{OutputReference, Transaction}

validator audience_holder(audience_holder_key_hash: VerificationKeyHash) {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _own_ref: OutputReference,
    tx: Transaction,
  ) {
    and {
      bytearray.length(audience_holder_key_hash) == 28,
      audience_holder_signed(audience_holder_key_hash, tx),
    }
  }

  else(_) {
    fail
  }
}

fn audience_holder_signed(
  audience_holder_key_hash: VerificationKeyHash,
  tx: Transaction,
) -> Bool {
  audience_holder_signatories_include(
    audience_holder_key_hash,
    tx.extra_signatories,
  )
}

fn audience_holder_signatories_include(
  audience_holder_key_hash: VerificationKeyHash,
  signatories: List<VerificationKeyHash>,
) -> Bool {
  list.has(signatories, audience_holder_key_hash)
}

test audience_holder_accepts_configured_signer() {
  let signer = #"11111111111111111111111111111111111111111111111111111111"

  audience_holder_signatories_include(signer, [signer])
}

test audience_holder_rejects_missing_configured_signer() {
  let signer = #"11111111111111111111111111111111111111111111111111111111"
  let other = #"22222222222222222222222222222222222222222222222222222222"

  !audience_holder_signatories_include(signer, [other])
}
