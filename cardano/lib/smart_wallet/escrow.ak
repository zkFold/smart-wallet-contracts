use aiken/builtin.{serialise_data}
use aiken/collection/list
use aiken/crypto.{blake2b_256}
use aiken/interval.{Interval}
use cardano/address.{Address, VerificationKey}
use cardano/assets.{
  AssetName, PolicyId, Value, lovelace_of, quantity_of, reduce,
}
use cardano/transaction.{
  Datum, InlineDatum, Input, Output, OutputReference, Transaction,
}
use smart_wallet/base64url
use smart_wallet/jwt
use smart_wallet/rsa
use smart_wallet/time
use smart_wallet/value

pub type ConfigDatum {
  rsa_modulus_hashes: List<ByteArray>,
}

pub type AudienceDatum {
  audience: ByteArray,
}

pub type ClaimReferences {
  config: ConfigDatum,
  audience: AudienceDatum,
}

type ClaimReferenceSearch {
  config_matches: Int,
  config: Option<ConfigDatum>,
  audience_matches: Int,
  audience: Option<AudienceDatum>,
}

pub type ClaimContext {
  outpoint: OutputReference,
  recipient: Address,
  relayer: Address,
  rsa_modulus_hash: ByteArray,
  message_representative_hash: ByteArray,
}

pub type ClaimContextEnvelope {
  domain: ByteArray,
  context: ClaimContext,
}

pub type EscrowDatum {
  email_hash: ByteArray,
  sender_refund_address: Address,
  refund_time: Int,
  // The relayer compensation budget is withheld from the recipient payout.
  fee_budget: Int,
}

pub type ClaimRedeemer {
  recipient: Address,
  relayer: Address,
  recipient_output_index: Int,
  header_b64: ByteArray,
  payload_b64: ByteArray,
  email_offset: Int,
  aud_offset: Int,
  exp_offset: Int,
  email_verified_offset: Int,
  rsa_modulus: ByteArray,
  proof: ByteArray,
}

pub type RefundRedeemer {
  refund_output_index: Int,
}

pub type EscrowRedeemer {
  Claim(ClaimRedeemer)
  Refund(RefundRedeemer)
}

// Claim transfers the escrow value to the recipient, minus the lovelace fee budget.
// Non-ADA assets cannot be used for relayer fees, so they must all appear in the recipient output.
pub fn claim_payout_is_valid(
  input_value: Value,
  fee_budget: Int,
  recipient: Address,
  recipient_output: Output,
) -> Bool {
  let input_lovelace = lovelace_of(input_value)
  let required_lovelace = input_lovelace - fee_budget

  // Cardano claims transfer all non-ADA assets to the recipient and reserve only lovelace for fees.
  and {
    fee_budget >= 0,
    input_lovelace >= fee_budget,
    recipient_output.address == recipient,
    lovelace_of(recipient_output.value) >= required_lovelace,
    value.contains_non_ada_assets(input_value, recipient_output.value),
  }
}

// Refund is only authorized by time: after the refund deadline, the full UTxO value returns to the sender.
pub fn refund_is_valid(
  datum: EscrowDatum,
  input_value: Value,
  validity_range: Interval,
  refund_output: Output,
) -> Bool {
  and {
    time.starts_at_or_after(validity_range, datum.refund_time),
    refund_output.address == datum.sender_refund_address,
    refund_output.value == input_value,
  }
}

// Only pubkey addresses can authorize relayer/refund-holder style signatures directly.
pub fn address_signed(address: Address, tx: Transaction) -> Bool {
  when address.payment_credential is {
    VerificationKey(key_hash) -> list.has(tx.extra_signatories, key_hash)
    _ -> False
  }
}

// The sigma statement is intentionally narrow: it binds one UTxO, recipient, relayer,
// active RSA modulus, and RS256 message representative.
pub fn claim_context(
  outpoint: OutputReference,
  recipient: Address,
  relayer: Address,
  rsa_modulus: ByteArray,
  message_representative: ByteArray,
) -> ClaimContext {
  ClaimContext {
    outpoint,
    recipient,
    relayer,
    rsa_modulus_hash: blake2b_256(rsa_modulus),
    message_representative_hash: blake2b_256(message_representative),
  }
}

pub fn claim_context_hash(context: ClaimContext) -> ByteArray {
  blake2b_256(
    serialise_data(
      ClaimContextEnvelope {
        // Keep this domain stable: it is part of the signed sigma-proof statement.
        domain: "zkFold.smart-wallet-v2.cardano.sigma.v1",
        context,
      },
    ),
  )
}

pub fn rs256_message_representative(
  header_b64: ByteArray,
  payload_b64: ByteArray,
) -> ByteArray {
  rsa.rs256_message_representative(header_b64, payload_b64)
}

// Claim reference inputs provide the active Google key set and the accepted audience.
pub fn reference_inputs_authorize(
  reference_inputs: List<Input>,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
  rsa_modulus: ByteArray,
) -> Bool {
  claim_authorized_audience(
    reference_inputs,
    config_policy_id,
    config_asset_name,
    audience_policy_id,
    rsa_modulus,
  ) != None
}

// Returns the authenticated audience when both reference inputs are present and the RSA modulus is active.
pub fn claim_authorized_audience(
  reference_inputs: List<Input>,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
  rsa_modulus: ByteArray,
) -> Option<ByteArray> {
  // Exactly one config token and exactly one audience token must be present as reference inputs.
  when
    find_claim_references(
      reference_inputs,
      config_policy_id,
      config_asset_name,
      audience_policy_id,
    )
  is {
    Some(references) ->
      if config_authorizes_modulus(references.config, rsa_modulus) {
        Some(references.audience.audience)
      } else {
        None
      }
    None -> None
  }
}

// Used by tests and diagnostics when the audience has already been authenticated elsewhere.
pub fn reference_inputs_match_audience(
  reference_inputs: List<Input>,
  audience_policy_id: PolicyId,
  expected_audience: ByteArray,
) -> Bool {
  when find_audience_datum(reference_inputs, audience_policy_id) is {
    Some(audience) -> audience.audience == expected_audience
    None -> False
  }
}

// JWT verification only checks public claims. The RSA signature is checked separately by the sigma proof.
pub fn jwt_public_fields_are_valid(
  validity_range: Interval,
  expected_audience: ByteArray,
  expected_email_hash: ByteArray,
  header_b64: ByteArray,
  payload_b64: ByteArray,
  email_offset: Int,
  aud_offset: Int,
  exp_offset: Int,
  email_verified_offset: Int,
) -> Bool {
  jwt.public_fields_are_valid(
    validity_range,
    expected_audience,
    expected_email_hash,
    header_b64,
    payload_b64,
    email_offset,
    aud_offset,
    exp_offset,
    email_verified_offset,
  )
}

pub fn base64url_decode(input: ByteArray) -> Option<ByteArray> {
  base64url.decode(input)
}

pub fn config_authorizes_modulus(
  config: ConfigDatum,
  rsa_modulus: ByteArray,
) -> Bool {
  list.has(config.rsa_modulus_hashes, blake2b_256(rsa_modulus))
}

pub fn find_config_datum(
  reference_inputs: List<Input>,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
) -> Option<ConfigDatum> {
  let matches = list.count(
    reference_inputs,
    fn(input) {
      quantity_of(input.output.value, config_policy_id, config_asset_name) == 1
    },
  )

  if matches == 1 {
    when
      list.find(
        reference_inputs,
        fn(input) {
          quantity_of(input.output.value, config_policy_id, config_asset_name) == 1
        },
      )
    is {
      Some(input) -> read_config_datum(input.output.datum)
      None -> None
    }
  } else {
    None
  }
}

pub fn find_audience_datum(
  reference_inputs: List<Input>,
  audience_policy_id: PolicyId,
) -> Option<AudienceDatum> {
  let matches = list.count(
    reference_inputs,
    fn(input) {
      policy_token_quantity(input.output.value, audience_policy_id) == 1
    },
  )

  if matches == 1 {
    when
      list.find(
        reference_inputs,
        fn(input) {
          policy_token_quantity(input.output.value, audience_policy_id) == 1
        },
      )
    is {
      Some(input) -> read_audience_datum(input.output.datum)
      None -> None
    }
  } else {
    None
  }
}

fn find_claim_references(
  reference_inputs: List<Input>,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
) -> Option<ClaimReferences> {
  let search = reference_inputs
    |> list.reduce(
        ClaimReferenceSearch {
          config_matches: 0,
          config: None,
          audience_matches: 0,
          audience: None,
        },
        fn(state, input) {
          collect_claim_reference_input(
            state,
            input,
            config_policy_id,
            config_asset_name,
            audience_policy_id,
          )
        },
      )

  if search.config_matches == 1 && search.audience_matches == 1 {
    when search.config is {
      Some(config) ->
        when search.audience is {
          Some(audience) -> Some(ClaimReferences { config, audience })
          None -> None
        }
      None -> None
    }
  } else {
    None
  }
}

fn collect_claim_reference_input(
  state: ClaimReferenceSearch,
  input: Input,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
) -> ClaimReferenceSearch {
  let config_matches = quantity_of(
    input.output.value,
    config_policy_id,
    config_asset_name,
  ) == 1
  let audience_matches = policy_token_quantity(
    input.output.value,
    audience_policy_id,
  ) == 1

  ClaimReferenceSearch {
    config_matches: state.config_matches + if config_matches {
      1
    } else {
      0
    },
    config: if config_matches {
      read_config_datum(input.output.datum)
    } else {
      state.config
    },
    audience_matches: state.audience_matches + if audience_matches {
      1
    } else {
      0
    },
    audience: if audience_matches {
      read_audience_datum(input.output.datum)
    } else {
      state.audience
    },
  }
}

fn read_config_datum(datum: Datum) -> Option<ConfigDatum> {
  when datum is {
    InlineDatum(data) -> {
      expect config: ConfigDatum = data
      Some(config)
    }
    _ -> None
  }
}

fn read_audience_datum(datum: Datum) -> Option<AudienceDatum> {
  when datum is {
    InlineDatum(data) -> {
      expect audience: AudienceDatum = data
      Some(audience)
    }
    _ -> None
  }
}

fn policy_token_quantity(value: Value, policy_id: PolicyId) -> Int {
  value
    |> reduce(
        0,
        fn(token_policy_id, _asset_name, quantity, total) {
          if token_policy_id == policy_id {
            total + quantity
          } else {
            total
          }
        },
      )
}
