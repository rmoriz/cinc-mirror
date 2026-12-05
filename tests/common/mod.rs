//! Shared integration-test fixtures.
//!
//! The module is compiled into several test binaries, and not every binary uses
//! every helper, so dead-code warnings are expected and suppressed here rather
//! than repeated at each item.

#![expect(
    dead_code,
    reason = "each test binary includes this module but uses only part of it"
)]

pub(crate) mod mirror;
pub(crate) mod packages;
pub(crate) mod registry;
