//! Single-host scheduling state for the native lane executor.
//!
//! This ledger is not policy, custody or signing authority. Protected admission
//! and an independent signer must authenticate the exact execution bindings;
//! ledger contents alone can never authorize a launcher or successful evidence.
//! In particular, [`model::Completion::Completed`] records scheduling termination
//! only and MUST NEVER be interpreted as pass evidence. The independent signer
//! must authenticate execution and its result before any pass can be published.
//! Discovery is GET-only; launcher dispatch and publication remain separate slices.

#![forbid(unsafe_code)]

pub mod discovery;
pub mod discovery_http;
pub mod discovery_policy;
pub mod model;
pub mod storage;
