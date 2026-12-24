//! Session persistence: the `SessionStore` that owns a transcript, the `Session` it hands
//! back, and the `History` a session holds, which also stands alone for a conversation
//! nobody stores. The shapes are `sandbx-session-message`'s.
//!
//! A transcript is append-only JSONL, never rewritten bar a torn last line `resume` cuts;
//! `record` says why. `SessionStore::new` takes whatever root it is handed, so keeping that
//! root outside the working tree is `sandbx-session-paths`' and not enforced here. Nothing
//! here expires or redacts a transcript, and it holds whatever a tool read into the
//! conversation; see `SECURITY.md`.
//!
//! `session` is the store and an open transcript, `history` what a turn is checked against
//! and added to, `record` the line format, `shape` what a legal history looks like, `vet`
//! which modes refuse a resume; `sandbx-owned-files` opens and checks the files. Spans and
//! not links: a crate `//!` may not link a private item.

mod history;
mod record;
mod session;
mod shape;
mod vet;

pub use history::History;
pub use session::{Session, SessionStore};
