//! Compatibility exports backed by the maintained `pastey` proc macros.

#![no_std]
#![forbid(unsafe_code)]

pub use pastey::{expr, item, paste};
