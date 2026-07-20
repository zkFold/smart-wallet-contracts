use aiken/crypto.{blake2b_256}
use aiken/interval.{Interval, after, before}
use aiken/primitive/bytearray
use cardano/address.{Address, from_verification_key}
use cardano/assets.{AssetName, PolicyId, Value, add, from_lovelace}
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference,
}
use smart_wallet/escrow.{
  AudienceDatum, ConfigDatum, EscrowDatum, base64url_decode, claim_context,
  claim_context_hash, claim_payout_is_valid, jwt_public_fields_are_valid,
  reference_inputs_authorize, reference_inputs_match_audience, refund_is_valid,
  rs256_message_representative,
}

fn repeat_byte(byte: Int, count: Int) -> ByteArray {
  if count <= 0 {
    #""
  } else {
    bytearray.concat(bytearray.push(#"", byte), repeat_byte(byte, count - 1))
  }
}

fn reference_input(index: Int, value: Value, datum: Datum) -> Input {
  Input {
    output_reference: OutputReference {
      transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
      output_index: index,
    },
    output: Output {
      address: from_verification_key(
        #"11111111111111111111111111111111111111111111111111111111",
      ),
      value,
      datum,
      reference_script: None,
    },
  }
}

fn config_input(
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  rsa_modulus_hashes: List<ByteArray>,
) -> Input {
  reference_input(
    0,
    from_lovelace(2_000_000)
      |> add(config_policy_id, config_asset_name, 1),
    InlineDatum(ConfigDatum { rsa_modulus_hashes }),
  )
}

fn audience_input(
  audience_policy_id: PolicyId,
  audience_asset_name: AssetName,
  audience: ByteArray,
) -> Input {
  reference_input(
    1,
    from_lovelace(2_000_000)
      |> add(audience_policy_id, audience_asset_name, 1),
    InlineDatum(AudienceDatum { audience }),
  )
}

const test_config_policy_id: PolicyId =
  #"22222222222222222222222222222222222222222222222222222222"

const test_config_asset_name: AssetName = #""

const test_audience_policy_id: PolicyId =
  #"33333333333333333333333333333333333333333333333333333333"

const test_audience_asset_name: AssetName = #""

const test_modulus: ByteArray = #"010203"

const test_message_representative: ByteArray = #"040506"

const test_valid_header_b64: ByteArray = "eyJhbGciOiJSUzI1NiJ9"

const test_bad_alg_header_b64: ByteArray = "eyJhbGciOiJIUzI1NiJ9"

const test_valid_payload_b64: ByteArray =
  "eyJlbWFpbCI6ImFsaWNlQGdtYWlsLmNvbSIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJhdWQiOiJzbWFydC13YWxsZXQiLCJleHAiOjE3MzAwMDAwMDB9"

const test_wrong_email_payload_b64: ByteArray =
  "eyJlbWFpbCI6ImJvYkBnbWFpbC5jb20iLCJlbWFpbF92ZXJpZmllZCI6dHJ1ZSwiYXVkIjoic21hcnQtd2FsbGV0IiwiZXhwIjoxNzMwMDAwMDAwfQ"

const test_unverified_payload_b64: ByteArray =
  "eyJlbWFpbCI6ImFsaWNlQGdtYWlsLmNvbSIsImVtYWlsX3ZlcmlmaWVkIjpmYWxzZSwiYXVkIjoic21hcnQtd2FsbGV0IiwiZXhwIjoxNzMwMDAwMDAwfQ"

const test_wrong_audience_payload_b64: ByteArray =
  "eyJlbWFpbCI6ImFsaWNlQGdtYWlsLmNvbSIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJhdWQiOiJvdGhlciIsImV4cCI6MTczMDAwMDAwMH0"

const test_email_offset: Int = 10

const test_aud_offset: Int = 56

const test_exp_offset: Int = 76

const test_email_verified_offset: Int = 44

fn test_outpoint(index: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: index,
  }
}

fn test_address(seed: ByteArray) -> Address {
  from_verification_key(seed)
}

fn test_claim_context_hash(
  outpoint_index: Int,
  recipient: Address,
  relayer: Address,
  rsa_modulus: ByteArray,
  message_representative: ByteArray,
) -> ByteArray {
  claim_context(
    test_outpoint(outpoint_index),
    recipient,
    relayer,
    rsa_modulus,
    message_representative,
  )
    |> claim_context_hash
}

fn valid_jwt_time_range() -> Interval {
  before(1_729_999_999_000)
}

test claim_payout_accepts_fee_budget_subtraction() {
  let recipient = from_verification_key(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let output = Output {
    address: recipient,
    value: from_lovelace(4_000_000),
    datum: NoDatum,
    reference_script: None,
  }

  claim_payout_is_valid(from_lovelace(5_000_000), 1_000_000, recipient, output)
}

test claim_payout_rejects_underfunded_cell() {
  let recipient = from_verification_key(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let output = Output {
    address: recipient,
    value: from_lovelace(1),
    datum: NoDatum,
    reference_script: None,
  }

  !claim_payout_is_valid(from_lovelace(1_000_000), 2_000_000, recipient, output)
}

test claim_payout_requires_non_ada_assets() {
  let recipient = from_verification_key(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let asset_value = from_lovelace(5_000_000)
    |> add(
        #"22222222222222222222222222222222222222222222222222222222",
        #"746f6b656e",
        1,
      )
  let output = Output {
    address: recipient,
    value: from_lovelace(4_000_000),
    datum: NoDatum,
    reference_script: None,
  }

  !claim_payout_is_valid(asset_value, 1_000_000, recipient, output)
}

test refund_accepts_full_value_after_timeout() {
  let sender = from_verification_key(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let datum = EscrowDatum {
    email_hash: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    sender_refund_address: sender,
    refund_time: 1_730_000_000_000,
    fee_budget: 1_000_000,
  }
  let value = from_lovelace(5_000_000)
  let output = Output {
    address: sender,
    value,
    datum: NoDatum,
    reference_script: None,
  }
  let tx_range = after(1_730_000_000_000)

  refund_is_valid(datum, value, tx_range, output)
}

test refund_rejects_before_timeout() {
  let sender = from_verification_key(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let datum = EscrowDatum {
    email_hash: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    sender_refund_address: sender,
    refund_time: 1_730_000_000_000,
    fee_budget: 1_000_000,
  }
  let value = from_lovelace(5_000_000)
  let output = Output {
    address: sender,
    value,
    datum: NoDatum,
    reference_script: None,
  }
  let tx_range = before(1_730_000_000_000)

  !refund_is_valid(datum, value, tx_range, output)
}

test reference_inputs_authorize_active_modulus_and_audience_token() {
  let references = [
    config_input(
      test_config_policy_id,
      test_config_asset_name,
      [blake2b_256(test_modulus)],
    ),
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_missing_config_token() {
  let references = [
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_wrong_config_token() {
  let references = [
    config_input(
      test_config_policy_id,
      #"77726f6e67",
      [blake2b_256(test_modulus)],
    ),
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_duplicate_config_token() {
  let config = config_input(
    test_config_policy_id,
    test_config_asset_name,
    [blake2b_256(test_modulus)],
  )
  let references = [
    config,
    config,
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_inactive_modulus() {
  let references = [
    config_input(
      test_config_policy_id,
      test_config_asset_name,
      [blake2b_256(#"999999")],
    ),
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_missing_audience_token() {
  let references = [
    config_input(
      test_config_policy_id,
      test_config_asset_name,
      [blake2b_256(test_modulus)],
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_wrong_audience_policy() {
  let wrong_audience_policy_id = #"44444444444444444444444444444444444444444444444444444444"
  let references = [
    config_input(
      test_config_policy_id,
      test_config_asset_name,
      [blake2b_256(test_modulus)],
    ),
    audience_input(
      wrong_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_reject_duplicate_audience_token() {
  let audience = audience_input(
    test_audience_policy_id,
    test_audience_asset_name,
    #"736d6172742d77616c6c6574",
  )
  let references = [
    config_input(
      test_config_policy_id,
      test_config_asset_name,
      [blake2b_256(test_modulus)],
    ),
    audience,
    audience,
  ]

  !reference_inputs_authorize(
    references,
    test_config_policy_id,
    test_config_asset_name,
    test_audience_policy_id,
    test_modulus,
  )
}

test reference_inputs_match_authenticated_audience() {
  let references = [
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  reference_inputs_match_audience(
    references,
    test_audience_policy_id,
    #"736d6172742d77616c6c6574",
  )
}

test reference_inputs_reject_wrong_authenticated_audience() {
  let references = [
    audience_input(
      test_audience_policy_id,
      test_audience_asset_name,
      #"736d6172742d77616c6c6574",
    ),
  ]

  !reference_inputs_match_audience(
    references,
    test_audience_policy_id,
    #"6f74686572",
  )
}

test base64url_decode_decodes_unpadded_payload() {
  base64url_decode("SGVsbG8") == Some("Hello")
}

test base64url_decode_rejects_invalid_length() {
  base64url_decode("A") == None
}

test base64url_decode_rejects_invalid_character() {
  base64url_decode("AAA$") == None
}

test jwt_public_fields_accept_valid_payload() {
  jwt_public_fields_are_valid(
    valid_jwt_time_range(),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_valid_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_bad_alg() {
  !jwt_public_fields_are_valid(
    valid_jwt_time_range(),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_bad_alg_header_b64,
    test_valid_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_wrong_email() {
  !jwt_public_fields_are_valid(
    valid_jwt_time_range(),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_wrong_email_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_unverified_email() {
  !jwt_public_fields_are_valid(
    valid_jwt_time_range(),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_unverified_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_wrong_audience() {
  !jwt_public_fields_are_valid(
    valid_jwt_time_range(),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_wrong_audience_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_expired_validity_upper_bound() {
  !jwt_public_fields_are_valid(
    before(1_730_000_000_000),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_valid_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test jwt_public_fields_reject_unbounded_validity_upper_bound() {
  !jwt_public_fields_are_valid(
    after(0),
    "smart-wallet",
    blake2b_256("alice@gmail.com"),
    test_valid_header_b64,
    test_valid_payload_b64,
    test_email_offset,
    test_aud_offset,
    test_exp_offset,
    test_email_verified_offset,
  )
}

test rs256_message_representative_has_expected_shape() {
  let message = rs256_message_representative(
    test_valid_header_b64,
    test_valid_payload_b64,
  )

  and {
    bytearray.length(message) == 256,
    bytearray.slice(message, 0, 1) == #"0001",
    bytearray.slice(message, 2, 203) == repeat_byte(255, 202),
    bytearray.at(message, 204) == 0,
    bytearray.slice(message, 205, 223) == #"3031300d060960864801650304020105000420",
  }
}

test rs256_message_representative_uses_signing_input_hash() {
  let message = rs256_message_representative(
    test_valid_header_b64,
    test_valid_payload_b64,
  )

  bytearray.slice(message, 224, 255) == #"fba1be68e70785cddfb3bef198769c0e259b8265b3c4c9ffa13602602a4eb057"
}

test claim_context_hash_is_32_bytes() {
  let recipient = test_address(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let relayer = test_address(
    #"22222222222222222222222222222222222222222222222222222222",
  )
  let hash = test_claim_context_hash(
    0,
    recipient,
    relayer,
    test_modulus,
    test_message_representative,
  )

  bytearray.length(hash) == 32
}

test claim_context_changes_when_outpoint_changes() {
  let recipient = test_address(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let relayer = test_address(
    #"22222222222222222222222222222222222222222222222222222222",
  )

  test_claim_context_hash(
    0,
    recipient,
    relayer,
    test_modulus,
    test_message_representative,
  ) != test_claim_context_hash(
    1,
    recipient,
    relayer,
    test_modulus,
    test_message_representative,
  )
}

test claim_context_changes_when_recipient_changes() {
  let relayer = test_address(
    #"22222222222222222222222222222222222222222222222222222222",
  )

  test_claim_context_hash(
    0,
    test_address(#"11111111111111111111111111111111111111111111111111111111"),
    relayer,
    test_modulus,
    test_message_representative,
  ) != test_claim_context_hash(
    0,
    test_address(#"33333333333333333333333333333333333333333333333333333333"),
    relayer,
    test_modulus,
    test_message_representative,
  )
}

test claim_context_changes_when_relayer_changes() {
  let recipient = test_address(
    #"11111111111111111111111111111111111111111111111111111111",
  )

  test_claim_context_hash(
    0,
    recipient,
    test_address(#"22222222222222222222222222222222222222222222222222222222"),
    test_modulus,
    test_message_representative,
  ) != test_claim_context_hash(
    0,
    recipient,
    test_address(#"33333333333333333333333333333333333333333333333333333333"),
    test_modulus,
    test_message_representative,
  )
}

test claim_context_changes_when_modulus_changes() {
  let recipient = test_address(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let relayer = test_address(
    #"22222222222222222222222222222222222222222222222222222222",
  )

  test_claim_context_hash(
    0,
    recipient,
    relayer,
    test_modulus,
    test_message_representative,
  ) != test_claim_context_hash(
    0,
    recipient,
    relayer,
    #"999999",
    test_message_representative,
  )
}

test claim_context_changes_when_message_representative_changes() {
  let recipient = test_address(
    #"11111111111111111111111111111111111111111111111111111111",
  )
  let relayer = test_address(
    #"22222222222222222222222222222222222222222222222222222222",
  )

  test_claim_context_hash(
    0,
    recipient,
    relayer,
    test_modulus,
    test_message_representative,
  ) != test_claim_context_hash(0, recipient, relayer, test_modulus, #"999999")
}
