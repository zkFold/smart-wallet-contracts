#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import pathlib
import re

RSA_BYTES = 256
ROUNDS = 8
RSA_EXPONENT = 65_537
CONTEXT_HASH_HEX = "ad8ea45b433ecc8d918df81cb357b69e87322da6a0914853eee81d6a543544b4"
SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def base64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def int_to_rsa_bytes(value: int) -> bytes:
    return value.to_bytes(RSA_BYTES, "big")


def blake2b_256(value: bytes) -> bytes:
    return hashlib.blake2b(value, digest_size=32).digest()


def aiken_string(value: str) -> str:
    return json.dumps(value)


def generate_cardano_sigma_proof(vector: dict) -> str:
    header_b64 = vector["headerB64"]
    payload_b64 = vector["payloadB64"]
    jwt_signature_b64 = vector["compactJwt"].split(".")[2]

    modulus = int(vector["rsaModulus"], 16)
    signature = int.from_bytes(base64url_decode(jwt_signature_b64), "big")
    digest = hashlib.sha256(f"{header_b64}.{payload_b64}".encode()).digest()
    message = b"\x00\x01" + (b"\xff" * 202) + b"\x00" + SHA256_DER_PREFIX + digest
    message_int = int.from_bytes(message, "big")

    if pow(signature, RSA_EXPONENT, modulus) != message_int:
        raise RuntimeError("test vector signature does not verify")

    commitments = [
        int_to_rsa_bytes(pow(int(round_data["witness"], 16), RSA_EXPONENT, modulus))
        for round_data in vector["rounds"][:ROUNDS]
    ]
    commitments_hash = blake2b_256(b"".join(blake2b_256(item) for item in commitments))
    context_hash = bytes.fromhex(CONTEXT_HASH_HEX)

    responses = []
    for index, round_data in enumerate(vector["rounds"][:ROUNDS]):
        witness = int(round_data["witness"], 16)
        challenge = int.from_bytes(
            blake2b_256(context_hash + commitments_hash + bytes([index])),
            "big",
        ) % RSA_EXPONENT
        responses.append(int_to_rsa_bytes(witness * pow(signature, challenge, modulus) % modulus))

    proof = b"".join(commitments + responses)
    if len(proof) != 16 * RSA_BYTES:
        raise RuntimeError(f"unexpected proof length: {len(proof)}")

    return proof.hex()


def validator_imports() -> str:
    return """use aiken/collection/list
use aiken/crypto.{blake2b_256}
use aiken/interval.{before}
use aiken/primitive/bytearray
use cardano/address.{Address, from_verification_key}
use cardano/assets.{AssetName, PolicyId, Value, add, from_lovelace}
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference, Transaction,
  placeholder, resolve_input,
}
use smart_wallet/escrow.{
  AudienceDatum, Claim, ClaimRedeemer, ConfigDatum, EscrowDatum,
  EscrowRedeemer, Refund, address_signed, claim_authorized_audience,
  claim_context, claim_context_hash, claim_payout_is_valid,
  jwt_public_fields_are_valid, refund_is_valid, rs256_message_representative,
}
use smart_wallet/sigma
"""


def fixture_source(vector: dict, proof_hex: str, include_negative_tests: bool) -> str:
    payload_text = base64url_decode(vector["payloadB64"]).decode()
    payload = json.loads(payload_text)
    email_offset = payload_text.index(f'"email":"{payload["email"]}"') + len("email") + 4
    aud_offset = payload_text.index(f'"aud":"{payload["aud"]}"') + len("aud") + 4
    exp_offset = payload_text.index(f'"exp":{payload["exp"]}') + len("exp") + 3
    email_verified_offset = payload_text.index('"email_verified":true') + len("email_verified") + 3
    fixture = f"""

const full_claim_config_policy_id: PolicyId =
  #"33333333333333333333333333333333333333333333333333333333"

const full_claim_config_asset_name: AssetName = #"636f6e666967"

const full_claim_audience_policy_id: PolicyId =
  #"44444444444444444444444444444444444444444444444444444444"

const full_claim_audience_asset_name: AssetName = #"61756430"

const full_claim_asset_policy_id: PolicyId =
  #"55555555555555555555555555555555555555555555555555555555"

const full_claim_asset_name: AssetName = #"746f6b656e"

const full_claim_recipient_key: ByteArray =
  #"11111111111111111111111111111111111111111111111111111111"

const full_claim_relayer_key: ByteArray =
  #"22222222222222222222222222222222222222222222222222222222"

const full_claim_other_key: ByteArray =
  #"abababababababababababababababababababababababababababab"

const full_claim_header_b64: ByteArray = {aiken_string(vector["headerB64"])}

const full_claim_payload_b64: ByteArray = {aiken_string(vector["payloadB64"])}

const full_claim_audience: ByteArray = {aiken_string(payload["aud"])}

const full_claim_modulus: ByteArray = #"{vector["rsaModulus"].removeprefix("0x")}"

const full_claim_proof: ByteArray = #"{proof_hex}"

const full_claim_email_offset: Int = {email_offset}

const full_claim_aud_offset: Int = {aud_offset}

const full_claim_exp_offset: Int = {exp_offset}

const full_claim_email_verified_offset: Int = {email_verified_offset}

fn full_claim_outpoint(index: Int) -> OutputReference {{
  OutputReference {{
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: index,
  }}
}}

fn full_claim_output(address: Address, value: Value, datum: Datum) -> Output {{
  Output {{
    address,
    value,
    datum,
    reference_script: None,
  }}
}}

fn full_claim_reference_input(
  index: Int,
  value: Value,
  datum: Datum,
) -> Input {{
  Input {{
    output_reference: full_claim_outpoint(index),
    output: full_claim_output(
      from_verification_key(
        #"99999999999999999999999999999999999999999999999999999999",
      ),
      value,
      datum,
    ),
  }}
}}

fn full_claim_input_value() -> Value {{
  from_lovelace(5_000_000)
    |> add(full_claim_asset_policy_id, full_claim_asset_name, 1)
}}

fn full_claim_recipient_value() -> Value {{
  from_lovelace(4_000_000)
    |> add(full_claim_asset_policy_id, full_claim_asset_name, 1)
}}

fn full_claim_config_input() -> Input {{
  full_claim_reference_input(
    1,
    from_lovelace(2_000_000)
      |> add(full_claim_config_policy_id, full_claim_config_asset_name, 1),
    InlineDatum(
      ConfigDatum {{
        rsa_modulus_hashes: [blake2b_256(full_claim_modulus)],
      }},
    ),
  )
}}

fn full_claim_inactive_config_input() -> Input {{
  full_claim_reference_input(
    1,
    from_lovelace(2_000_000)
      |> add(full_claim_config_policy_id, full_claim_config_asset_name, 1),
    InlineDatum(
      ConfigDatum {{
        rsa_modulus_hashes: [#"0000000000000000000000000000000000000000000000000000000000000000"],
      }},
    ),
  )
}}

fn full_claim_audience_input() -> Input {{
  full_claim_reference_input(
    2,
    from_lovelace(2_000_000)
      |> add(full_claim_audience_policy_id, full_claim_audience_asset_name, 1),
    InlineDatum(AudienceDatum {{ audience: full_claim_audience }}),
  )
}}

fn full_claim_wrong_audience_input() -> Input {{
  full_claim_reference_input(
    2,
    from_lovelace(2_000_000)
      |> add(full_claim_audience_policy_id, full_claim_audience_asset_name, 1),
    InlineDatum(AudienceDatum {{ audience: "wrong-audience" }}),
  )
}}

fn full_claim_own_input(value: Value) -> Input {{
  Input {{
    output_reference: full_claim_outpoint(0),
    output: full_claim_output(
      from_verification_key(full_claim_relayer_key),
      value,
      NoDatum,
    ),
  }}
}}

fn full_claim_recipient_output(recipient: Address, value: Value) -> Output {{
  full_claim_output(recipient, value, NoDatum)
}}

fn full_claim_tx(
  extra_signatories: List<ByteArray>,
  reference_inputs: List<Input>,
  outputs: List<Output>,
) -> Transaction {{
  Transaction {{
    ..placeholder,
    inputs: [full_claim_own_input(full_claim_input_value())],
    reference_inputs,
    outputs,
    validity_range: before(4_102_444_799_000),
    extra_signatories,
  }}
}}

fn full_claim_datum() -> EscrowDatum {{
  EscrowDatum {{
    email_hash: blake2b_256("user@gmail.com"),
    sender_refund_address: from_verification_key(full_claim_relayer_key),
    refund_time: 0,
    fee_budget: 1_000_000,
  }}
}}

fn full_claim_redeemer(
  recipient: Address,
  relayer: Address,
) -> EscrowRedeemer {{
  Claim(
    ClaimRedeemer {{
      recipient,
      relayer,
      recipient_output_index: 0,
      header_b64: full_claim_header_b64,
      payload_b64: full_claim_payload_b64,
      email_offset: full_claim_email_offset,
      aud_offset: full_claim_aud_offset,
      exp_offset: full_claim_exp_offset,
      email_verified_offset: full_claim_email_verified_offset,
      rsa_modulus: full_claim_modulus,
      proof: full_claim_proof,
    }},
  )
}}

fn full_claim_spend_with(
  tx: Transaction,
  datum: EscrowDatum,
  redeemer: EscrowRedeemer,
) -> Bool {{
  email_escrow.spend(
    full_claim_config_policy_id,
    full_claim_config_asset_name,
    full_claim_audience_policy_id,
    Some(datum),
    redeemer,
    full_claim_outpoint(0),
    tx,
  )
}}

test full_claim_spend_accepts_synthetic_sigma_vector() {{
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let tx = full_claim_tx(
    [full_claim_relayer_key],
    [full_claim_config_input(), full_claim_audience_input()],
    [full_claim_recipient_output(recipient, full_claim_recipient_value())],
  )

  full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}}
"""

    if include_negative_tests:
        fixture += """

test full_claim_spend_rejects_missing_relayer_signature() {
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let tx = full_claim_tx(
    [],
    [full_claim_config_input(), full_claim_audience_input()],
    [full_claim_recipient_output(recipient, full_claim_recipient_value())],
  )

  !full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}

test full_claim_spend_rejects_inactive_modulus() {
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let tx = full_claim_tx(
    [full_claim_relayer_key],
    [full_claim_inactive_config_input(), full_claim_audience_input()],
    [full_claim_recipient_output(recipient, full_claim_recipient_value())],
  )

  !full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}

test full_claim_spend_rejects_wrong_audience() {
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let tx = full_claim_tx(
    [full_claim_relayer_key],
    [full_claim_config_input(), full_claim_wrong_audience_input()],
    [full_claim_recipient_output(recipient, full_claim_recipient_value())],
  )

  !full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}

test full_claim_spend_rejects_underfunded_payout() {
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let underfunded_value = from_lovelace(3_999_999)
    |> add(full_claim_asset_policy_id, full_claim_asset_name, 1)
  let tx = full_claim_tx(
    [full_claim_relayer_key],
    [full_claim_config_input(), full_claim_audience_input()],
    [full_claim_recipient_output(recipient, underfunded_value)],
  )

  !full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}

test full_claim_spend_rejects_recipient_mismatch() {
  let recipient = from_verification_key(full_claim_recipient_key)
  let relayer = from_verification_key(full_claim_relayer_key)
  let other_recipient = from_verification_key(full_claim_other_key)
  let tx = full_claim_tx(
    [full_claim_relayer_key],
    [full_claim_config_input(), full_claim_audience_input()],
    [full_claim_recipient_output(other_recipient, full_claim_recipient_value())],
  )

  !full_claim_spend_with(tx, full_claim_datum(), full_claim_redeemer(recipient, relayer))
}
"""

    return fixture


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("repo_root", type=pathlib.Path)
    parser.add_argument("work_dir", type=pathlib.Path)
    parser.add_argument("--mode", choices=("budget", "integration"), default="integration")
    args = parser.parse_args()

    vector_path = args.repo_root / "test-vectors" / "sigma-valid.json"
    validator_path = args.work_dir / "validators" / "escrow.ak"
    vector = json.loads(vector_path.read_text())
    proof_hex = generate_cardano_sigma_proof(vector)

    source = validator_path.read_text()
    source = re.sub(
        r"(?s)\A.*?(?=validator email_escrow)",
        validator_imports() + "\n",
        source,
        count=1,
    )
    source = source.rstrip() + fixture_source(
        vector,
        proof_hex,
        include_negative_tests=args.mode == "integration",
    )
    validator_path.write_text(source)


if __name__ == "__main__":
    main()
