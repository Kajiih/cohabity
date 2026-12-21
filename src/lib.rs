//! Lets your dotfiles and apps share JSON, JSONC, TOML, and YAML config files without silent overwrites.

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

mod analysis;
#[doc(hidden)]
pub mod architecture;
#[doc(hidden)]
pub mod cli;
mod codec;
mod diff;
mod domain;
mod engine;
mod locate;
mod optic;
mod plan;
mod report;
mod store;
