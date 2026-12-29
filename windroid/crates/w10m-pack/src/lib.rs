//! Windows' files in as few bytes as possible.
//!
//! The packer looks into appx packages, which hold two thirds of the apps' bytes in deflate's weak
//! compression, stores equal contents once, puts similar ones next to each other and compresses them in
//! independent blocks with models made for this data (`cm`). The unpacker restores every file bit by bit,
//! the signed packages included, on several processors at once.

pub mod appx;
pub mod change;
pub mod cm;
pub mod drive;
pub mod index;
pub mod lzma;
pub mod pack;
pub mod pe;
/// Registry hives, from the tool that writes the image's.
#[path = "../../w10m-image/src/regf.rs"]
pub mod regf;
pub mod unpack;

pub type Result<T> = std::result::Result<T, String>;

/// Says what was being done when something failed.
pub trait Context<T> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T>;
}

impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|e| format!("{}: {e}", what()))
    }
}
