//! [`same`]: the one constant-time comparison of secrets in the core (ADR-018, rule 5). Token
//! hashes, code hashes, vault proofs, authenticator codes, and passkey user handles are compared
//! through it, never with `==`.

use subtle::ConstantTimeEq;

/// Whether two byte strings are equal, in time that depends on their lengths only, never on
/// their contents (`subtle`). Lengths are public: callers compare fixed-length values (hashes,
/// digests, codes) or values whose length reveals nothing.
pub fn same(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_bytes_are_the_same() {
        assert!(same(&[], &[]));
        assert!(same(&[1, 2, 3], &[1, 2, 3]));
        assert!(same(&[0; 32], &[0; 32]));
    }

    #[test]
    fn any_difference_is_found() {
        let base = [7u8; 32];
        for index in 0..base.len() {
            for bit in 0..8 {
                let mut other = base;
                other[index] ^= 1 << bit;
                assert!(!same(&base, &other), "byte {index}, bit {bit}");
            }
        }
    }

    #[test]
    fn other_lengths_differ() {
        assert!(!same(&[1, 2], &[1, 2, 3]));
        assert!(!same(&[1, 2, 3], &[1, 2]));
        assert!(!same(&[], &[0]));
    }
}
