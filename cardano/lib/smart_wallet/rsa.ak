use aiken/crypto.{sha2_256}
use aiken/primitive/bytearray

pub fn rs256_message_representative(
  header_b64: ByteArray,
  payload_b64: ByteArray,
) -> ByteArray {
  let signing_input = bytearray.concat(
    bytearray.concat(header_b64, #"2e"),
    payload_b64,
  )

  // Google RS256 uses EMSA-PKCS1-v1_5 with SHA-256 for 2048-bit RSA keys.
  emsa_pkcs1_v1_5_encode_sha256(sha2_256(signing_input))
}

fn emsa_pkcs1_v1_5_encode_sha256(hash: ByteArray) -> ByteArray {
  bytearray.concat(emsa_sha256_prefix, hash)
}

const emsa_sha256_prefix: ByteArray =
  #"0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff003031300d060960864801650304020105000420"
