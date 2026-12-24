//! Functions discovered by local GDK analysis.

/// An owned snapshot of a discovered function. Addresses are virtual addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub address: u64,
    pub size: u64,
    pub name: String,
}
