//! Answers questions about a network for every packet at once, instead of trying some.
#![forbid(unsafe_code)]

mod checks;
mod diff;
pub mod route;
pub mod sim;
pub mod space;

pub use checks::{Check, Options, Report, Trace, TraceEnd, TraceHop, check, packet, trace, traces};
pub use diff::{Change, Diff, diff};
