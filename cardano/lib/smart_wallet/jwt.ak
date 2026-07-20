use aiken/crypto.{blake2b_256}
use aiken/interval.{Interval}
use aiken/primitive/bytearray
use smart_wallet/base64url
use smart_wallet/time

pub fn public_fields_are_valid(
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
  // The validator checks only the public JWT fields needed by the protocol. The RSA signature is
  // authenticated separately by the sigma proof over the RS256 message representative.
  when base64url.decode(header_b64) is {
    Some(header) ->
      when base64url.decode(payload_b64) is {
        Some(payload) ->
          validate_decoded_public_fields(
            validity_range,
            expected_audience,
            expected_email_hash,
            header,
            payload,
            email_offset,
            aud_offset,
            exp_offset,
            email_verified_offset,
          )
        None -> False
      }
    None -> False
  }
}

fn validate_decoded_public_fields(
  validity_range: Interval,
  expected_audience: ByteArray,
  expected_email_hash: ByteArray,
  header: ByteArray,
  payload: ByteArray,
  email_offset: Int,
  aud_offset: Int,
  exp_offset: Int,
  email_verified_offset: Int,
) -> Bool {
  when json_string_value(header, #"22616c67223a22") is {
    Some(alg) ->
      when
        json_string_value_at(payload, #"22656d61696c223a22", email_offset)
      is {
        Some(email) ->
          when json_string_value_at(payload, #"22617564223a22", aud_offset) is {
            Some(audience) ->
              when json_exp_seconds_at(payload, exp_offset) is {
                Some(exp) -> and {
                    alg == "RS256",
                    blake2b_256(email) == expected_email_hash,
                    json_true_literal_at(payload, email_verified_offset),
                    audience == expected_audience,
                    time.upper_before_exp(validity_range, exp),
                  }
                None -> False
              }
            None -> False
          }
        None -> False
      }
    None -> False
  }
}

fn json_string_value_at(
  json: ByteArray,
  prefix: ByteArray,
  value_offset: Int,
) -> Option<ByteArray> {
  if bytearray_matches_before_offset(json, value_offset, prefix) {
    read_unescaped_json_string(json, bytearray.length(json), value_offset, #"")
  } else {
    None
  }
}

fn json_string_value(json: ByteArray, prefix: ByteArray) -> Option<ByteArray> {
  when bytearray.index_of(json, prefix) is {
    Some((_, end)) ->
      read_unescaped_json_string(json, bytearray.length(json), end + 1, #"")
    None -> None
  }
}

fn read_unescaped_json_string(
  json: ByteArray,
  json_length: Int,
  index: Int,
  value: ByteArray,
) -> Option<ByteArray> {
  if index >= json_length {
    None
  } else {
    let byte = bytearray.at(json, index)

    if byte == 34 {
      Some(value)
    } else if byte == 92 || byte < 32 || byte > 127 {
      None
    } else {
      read_unescaped_json_string(
        json,
        json_length,
        index + 1,
        bytearray.concat(value, bytearray.push(#"", byte)),
      )
    }
  }
}

fn json_true_literal_at(json: ByteArray, value_offset: Int) -> Bool {
  and {
    bytearray_matches_before_offset(
      json,
      value_offset,
      #"22656d61696c5f7665726966696564223a",
    ),
    bytearray_matches_at(json, value_offset, #"74727565"),
  }
}

fn json_exp_seconds_at(json: ByteArray, value_offset: Int) -> Option<Int> {
  if bytearray_matches_before_offset(json, value_offset, #"22657870223a") {
    parse_exp_digits(json, bytearray.length(json), value_offset, False, 0)
  } else {
    None
  }
}

fn bytearray_matches_before_offset(
  bytes: ByteArray,
  value_offset: Int,
  prefix: ByteArray,
) -> Bool {
  let prefix_length = bytearray.length(prefix)

  if value_offset < prefix_length {
    False
  } else {
    bytearray_matches_at(bytes, value_offset - prefix_length, prefix)
  }
}

fn bytearray_matches_at(
  bytes: ByteArray,
  offset: Int,
  expected: ByteArray,
) -> Bool {
  let expected_length = bytearray.length(expected)

  if offset < 0 || offset + expected_length > bytearray.length(bytes) {
    False
  } else {
    bytearray.slice(bytes, offset, offset + expected_length - 1) == expected
  }
}

fn parse_exp_digits(
  json: ByteArray,
  json_length: Int,
  index: Int,
  seen_digit: Bool,
  value: Int,
) -> Option<Int> {
  if index >= json_length {
    if seen_digit {
      Some(value)
    } else {
      None
    }
  } else {
    let byte = bytearray.at(json, index)

    if byte >= 48 && byte <= 57 {
      parse_exp_digits(
        json,
        json_length,
        index + 1,
        True,
        value * 10 + byte - 48,
      )
    } else if byte == 44 || byte == 125 {
      if seen_digit {
        Some(value)
      } else {
        None
      }
    } else {
      None
    }
  }
}
