use aiken/collection/list
use aiken/primitive/bytearray
use cardano/address.{Address}
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{OutputReference, Transaction, resolve_input}
use smart_wallet/escrow.{
  Claim, EscrowDatum, EscrowRedeemer, Refund, address_signed,
  claim_authorized_audience, claim_context, claim_context_hash,
  claim_payout_is_valid, jwt_public_fields_are_valid, refund_is_valid,
  rs256_message_representative,
}
use smart_wallet/sigma

validator email_escrow(
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
) {
  spend(
    datum: Option<EscrowDatum>,
    redeemer: EscrowRedeemer,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(escrow_datum) = datum
    let own_output = resolve_input(tx.inputs, own_ref)

    when redeemer is {
      Claim(claim) -> {
        let recipient_output = list.expect_at(
          tx.outputs,
          claim.recipient_output_index,
        )

        // The claim path spends one escrow UTxO, pays the recipient, and relies on two authenticated
        // reference inputs: one for the active RSA modulus set and one for the Google audience.
        and {
          bytearray.length(escrow_datum.email_hash) == 32,
          bytearray.length(config_policy_id) == 28,
          bytearray.length(audience_policy_id) == 28,
          bytearray.length(config_asset_name) <= 32,
          address_signed(claim.relayer, tx),
          claim_payout_is_valid(
            own_output.value,
            escrow_datum.fee_budget,
            claim.recipient,
            recipient_output,
          ),
          verify_claim_authorization(
            tx,
            config_policy_id,
            config_asset_name,
            audience_policy_id,
            own_ref,
            escrow_datum.email_hash,
            claim.recipient,
            claim.relayer,
            claim.rsa_modulus,
            claim.header_b64,
            claim.payload_b64,
            claim.email_offset,
            claim.aud_offset,
            claim.exp_offset,
            claim.email_verified_offset,
            claim.proof,
          ),
        }
      }

      Refund(refund) -> {
        let refund_output = list.expect_at(
          tx.outputs,
          refund.refund_output_index,
        )

        refund_is_valid(
          escrow_datum,
          own_output.value,
          tx.validity_range,
          refund_output,
        )
      }
    }
  }

  else(_) {
    fail
  }
}

fn verify_claim_authorization(
  tx: Transaction,
  config_policy_id: PolicyId,
  config_asset_name: AssetName,
  audience_policy_id: PolicyId,
  own_ref: OutputReference,
  email_hash: ByteArray,
  recipient: Address,
  relayer: Address,
  rsa_modulus: ByteArray,
  header_b64: ByteArray,
  payload_b64: ByteArray,
  email_offset: Int,
  aud_offset: Int,
  exp_offset: Int,
  email_verified_offset: Int,
  proof: ByteArray,
) -> Bool {
  let message = rs256_message_representative(header_b64, payload_b64)
  // The sigma proof statement is bound to the consumed UTxO and the transaction recipients.
  let context_hash = claim_context(
    own_ref,
    recipient,
    relayer,
    rsa_modulus,
    message,
  )
    |> claim_context_hash

  when
    claim_authorized_audience(
      tx.reference_inputs,
      config_policy_id,
      config_asset_name,
      audience_policy_id,
      rsa_modulus,
    )
  is {
    Some(audience) -> and {
        jwt_public_fields_are_valid(
          tx.validity_range,
          audience,
          email_hash,
          header_b64,
          payload_b64,
          email_offset,
          aud_offset,
          exp_offset,
          email_verified_offset,
        ),
        sigma_proof_is_valid(context_hash, rsa_modulus, message, proof),
      }
    None -> False
  }
}

fn sigma_proof_is_valid(
  context_hash: ByteArray,
  rsa_modulus: ByteArray,
  message: ByteArray,
  proof: ByteArray,
) -> Bool {
  sigma.proof_is_valid(context_hash, rsa_modulus, message, proof)
}
