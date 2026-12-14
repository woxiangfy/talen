//! GF(2^8) arithmetic for the FEC codec.
//!
//! Only three scalar operations are needed: multiply, divide and
//! `out ^= c * input`. The field uses `x^8 + x^4 + x^3 + x^2 + 1` (0x1D),
//! the polynomial the previous dependency used, so every result is
//! bit-identical and the wire format does not change.

/// Irreducible polynomial of the field, without the implicit `x^8` term.
const POLYNOMIAL: u8 = 0x1d;

/// `EXP[i]` is the product of `i` copies of the generator, `LOG` its inverse.
const fn generate_tables() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];
    let mut value: u16 = 1;
    let mut index = 0;
    while index < 255 {
        exp[index] = value as u8;
        log[value as usize] = index as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= 0x100 | POLYNOMIAL as u16;
        }
        index += 1;
    }
    (exp, log)
}

const TABLES: ([u8; 256], [u8; 256]) = generate_tables();
const EXP: [u8; 256] = TABLES.0;
const LOG: [u8; 256] = TABLES.1;

/// Multiply two elements.
pub(super) fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    EXP[(LOG[a as usize] as usize + LOG[b as usize] as usize) % 255]
}

/// Divide `a` by `b`. `b` may not be 0; callers derive it from a nonzero
/// pivot of the elimination matrix.
pub(super) fn div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    assert!(b != 0, "divisor is 0");
    EXP[(LOG[a as usize] as usize + 255 - LOG[b as usize] as usize) % 255]
}

/// `out[i] ^= c * input[i]`. Both slices must have the same length.
pub(super) fn mul_slice_xor(c: u8, input: &[u8], out: &mut [u8]) {
    assert_eq!(input.len(), out.len());
    let mut table = [0u8; 256];
    for (value, entry) in table.iter_mut().enumerate().skip(1) {
        *entry = mul(c, value as u8);
    }
    for (input, out) in input.iter().zip(out.iter_mut()) {
        *out ^= table[*input as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::{div, mul, mul_slice_xor};
    use reed_solomon_erasure::galois_8 as reference;

    #[test]
    fn field_arithmetic_matches_reference() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                assert_eq!(mul(a, b), reference::mul(a, b), "mul({a}, {b})");
                if b != 0 {
                    assert_eq!(div(a, b), reference::div(a, b), "div({a}, {b})");
                }
            }
        }
    }

    #[test]
    fn slice_xor_matches_reference() {
        let input: Vec<u8> = (0..=u8::MAX).collect();
        for c in 0..=u8::MAX {
            let mut ours = [0xa5u8; 256];
            let mut theirs = ours;
            mul_slice_xor(c, &input, &mut ours);
            reference::mul_slice_xor(c, &input, &mut theirs);
            assert_eq!(ours, theirs, "coefficient {c}");
        }
    }
}
