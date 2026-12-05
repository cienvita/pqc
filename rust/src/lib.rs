//! SHA-3/SHAKE (FIPS 202) and ML-DSA (FIPS 204).
//!
//! Not reviewed for side channels; do not use it to protect real keys.

#![forbid(unsafe_code)]
// The arithmetic indexes several arrays with one counter throughout.
#![allow(clippy::needless_range_loop)]

pub mod mldsa;
pub mod shake;
