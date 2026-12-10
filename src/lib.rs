//! Lets your dotfiles and apps share JSON, JSONC, TOML, and YAML config files without silent overwrites.

#[cfg(test)]
#[macro_use]
extern crate pretty_assertions;

/// Declares the [`crate::architecture::ArchitectureComponent`] that the enclosing root module belongs to.
#[doc(hidden)]
#[macro_export]
macro_rules! architecture_component {
    ($component:ident) => {
        const _ARCHITECTURE_COMPONENT: $crate::architecture::ArchitectureComponent =
            $crate::architecture::ArchitectureComponent::$component;
    };
}

mod analysis;
#[doc(hidden)]
pub mod architecture;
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
