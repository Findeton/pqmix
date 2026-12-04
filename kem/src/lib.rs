//! Host transport and strict public opening for the ML-KEM-1024 voting profile.
mod terminal;
mod transport;
use std::io;
pub use terminal::{
    freeze_terminal, hex_digest, parse_quorum, parse_root, publish_new, verify_terminal,
    write_terminal, Hash, Opening, Quorum, TerminalHeader, Verification, FINAL_WIDTH, HEADER_BYTES,
};
pub use transport::{open_recipient, recipient_opening, run_demo, DemoReport, SyntheticTransport};
pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
