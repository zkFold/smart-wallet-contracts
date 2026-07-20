use aiken/builtin.{exp_mod_integer}
use aiken/collection/list
use aiken/crypto.{blake2b_256}
use aiken/primitive/bytearray

const rsa_bytes: Int = 256

const rounds: Int = 8

const rsa_exponent: Int = 65_537

const proof_bytes: Int = 16 * rsa_bytes

pub fn proof_is_valid(
  context_hash: ByteArray,
  rsa_modulus: ByteArray,
  message: ByteArray,
  proof: ByteArray,
) -> Bool {
  if valid_input_lengths(context_hash, rsa_modulus, message, proof) {
    let modulus = bytearray.to_int_big_endian(rsa_modulus)
    let message_int = bytearray.to_int_big_endian(message)

    if bytearray.at(rsa_modulus, rsa_bytes - 1) % 2 == 1 {
      if proof_element_is_valid(message_int, modulus) {
        let commitments_hash = commitments_hash(proof)

        all_rounds_are_valid(
          bytearray.concat(context_hash, commitments_hash),
          modulus,
          message_int,
          proof,
          0,
        )
      } else {
        False
      }
    } else {
      False
    }
  } else {
    False
  }
}

fn valid_input_lengths(
  context_hash: ByteArray,
  rsa_modulus: ByteArray,
  message: ByteArray,
  proof: ByteArray,
) -> Bool {
  and {
    bytearray.length(context_hash) == 32,
    bytearray.length(rsa_modulus) == rsa_bytes,
    bytearray.length(message) == rsa_bytes,
    bytearray.length(proof) == proof_bytes,
  }
}

fn all_rounds_are_valid(
  challenge_prefix: ByteArray,
  modulus: Int,
  message: Int,
  proof: ByteArray,
  round: Int,
) -> Bool {
  if round == rounds {
    True
  } else {
    let commitment = proof_element(proof, round)
    let response = proof_element(proof, rounds + round)
    let commitment_int = bytearray.to_int_big_endian(commitment)
    let response_int = bytearray.to_int_big_endian(response)

    if proof_element_is_valid(commitment_int, modulus) {
      if proof_element_is_valid(response_int, modulus) {
        and {
          round_is_valid(
            challenge_prefix,
            modulus,
            message,
            commitment_int,
            response_int,
            round,
          ),
          all_rounds_are_valid(
            challenge_prefix,
            modulus,
            message,
            proof,
            round + 1,
          ),
        }
      } else {
        False
      }
    } else {
      False
    }
  }
}

fn round_is_valid(
  challenge_prefix: ByteArray,
  modulus: Int,
  message: Int,
  commitment: Int,
  response: Int,
  round: Int,
) -> Bool {
  let challenge = challenge(challenge_prefix, round)
  let lhs = exp_mod_integer(response, rsa_exponent, modulus)
  let message_power = exp_mod_integer(message, challenge, modulus)
  let rhs = commitment * message_power % modulus

  lhs == rhs
}

fn proof_element_is_valid(value: Int, modulus: Int) -> Bool {
  and {
    value > 0,
    value < modulus,
  }
}

fn proof_element(proof: ByteArray, index: Int) -> ByteArray {
  let offset = index * rsa_bytes
  bytearray.slice(proof, offset, offset + rsa_bytes - 1)
}

fn commitments_hash(proof: ByteArray) -> ByteArray {
  hash_commitments(proof, 0, #"")
}

fn hash_commitments(
  proof: ByteArray,
  round: Int,
  accumulator: ByteArray,
) -> ByteArray {
  if round == rounds {
    blake2b_256(accumulator)
  } else {
    hash_commitments(
      proof,
      round + 1,
      bytearray.concat(accumulator, blake2b_256(proof_element(proof, round))),
    )
  }
}

fn challenge(challenge_prefix: ByteArray, round: Int) -> Int {
  blake2b_256(
    bytearray.concat(challenge_prefix, bytearray.from_int_big_endian(round, 1)),
  )
    |> bytearray.to_int_big_endian
    |> modulo(rsa_exponent)
}

fn modulo(value: Int, modulus: Int) -> Int {
  value % modulus
}

fn proof_blob(auts: List<Int>, responses: List<Int>) -> ByteArray {
  list.concat(auts, responses)
    |> list.reduce(
        #"",
        fn(accumulator, value) {
          bytearray.concat(
            accumulator,
            bytearray.from_int_big_endian(value, rsa_bytes),
          )
        },
      )
}

const test_context_hash: ByteArray =
  #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

fn test_modulus() -> ByteArray {
  bytearray.from_int_big_endian(3233, rsa_bytes)
}

fn test_message() -> ByteArray {
  bytearray.from_int_big_endian(2557, rsa_bytes)
}

fn test_proof() -> ByteArray {
  proof_blob(
    [1752, 1211, 3086, 2369, 3061, 47, 908, 615],
    [1514, 834, 1021, 1142, 2762, 2376, 282, 1143],
  )
}

test sigma_proof_accepts_valid_transcript() {
  proof_is_valid(
    test_context_hash,
    test_modulus(),
    test_message(),
    test_proof(),
  )
}

test sigma_proof_rejects_wrong_context() {
  !proof_is_valid(
    #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    test_modulus(),
    test_message(),
    test_proof(),
  )
}

test sigma_proof_rejects_wrong_response() {
  let bad_proof = proof_blob(
    [1752, 1211, 3086, 2369, 3061, 47, 908, 615],
    [1514, 834, 1021, 1142, 2762, 2376, 282, 1144],
  )

  !proof_is_valid(test_context_hash, test_modulus(), test_message(), bad_proof)
}

test sigma_proof_rejects_short_proof() {
  !proof_is_valid(test_context_hash, test_modulus(), test_message(), #"01")
}
