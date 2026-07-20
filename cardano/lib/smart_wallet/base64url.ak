use aiken/primitive/bytearray

pub fn decode(input: ByteArray) -> Option<ByteArray> {
  let input_length = bytearray.length(input)

  if input_length % 4 == 1 {
    None
  } else {
    decode_loop(input, input_length, 0, 0, input_length * 3 / 4, #"")
  }
}

fn decode_loop(
  input: ByteArray,
  input_length: Int,
  input_index: Int,
  output_index: Int,
  output_length: Int,
  output: ByteArray,
) -> Option<ByteArray> {
  if input_index >= input_length {
    Some(output)
  } else {
    let value0 = value(bytearray.at(input, input_index))
    let value1 = value(bytearray.at(input, input_index + 1))
    let value2 = if input_index + 2 < input_length {
      value(bytearray.at(input, input_index + 2))
    } else {
      0
    }
    let value3 = if input_index + 3 < input_length {
      value(bytearray.at(input, input_index + 3))
    } else {
      0
    }

    if value0 < 0 || value1 < 0 || value2 < 0 || value3 < 0 {
      None
    } else {
      let decoded = value0 * 262_144 + value1 * 4_096 + value2 * 64 + value3
      let (output, output_index) = append_decoded_chunk(
        output,
        output_index,
        output_length,
        decoded,
      )

      decode_loop(
        input,
        input_length,
        input_index + 4,
        output_index,
        output_length,
        output,
      )
    }
  }
}

fn append_decoded_chunk(
  output: ByteArray,
  output_index: Int,
  output_length: Int,
  decoded: Int,
) -> (ByteArray, Int) {
  let remaining = output_length - output_index

  if remaining <= 0 {
    (output, output_index)
  } else if remaining >= 3 {
    (
      bytearray.concat(output, bytearray.from_int_big_endian(decoded, 3)),
      output_index + 3,
    )
  } else if remaining == 2 {
    (
      bytearray.concat(
        output,
        bytearray.slice(bytearray.from_int_big_endian(decoded, 3), 0, 1),
      ),
      output_index + 2,
    )
  } else {
    (
      bytearray.concat(
        output,
        bytearray.slice(bytearray.from_int_big_endian(decoded, 3), 0, 0),
      ),
      output_index + 1,
    )
  }
}

fn value(byte: Int) -> Int {
  if byte >= 65 && byte <= 90 {
    byte - 65
  } else if byte >= 97 && byte <= 122 {
    byte - 71
  } else if byte >= 48 && byte <= 57 {
    byte + 4
  } else if byte == 45 {
    62
  } else if byte == 95 {
    63
  } else {
    -1
  }
}
