//! The GTK and Qt bridges pin native-theme 0.5.7, which only uses this macro.
//! Its expansion uses serde directly and needs no serde_with runtime helpers.

#![no_std]
#![forbid(unsafe_code)]

pub use serde_with_macros::skip_serializing_none;
