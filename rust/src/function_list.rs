//! Exact name lookup in owned function lists from the native or request API.
use crate::{Error, Function, Result, model};

/// Look up a function in a list belonging to one binary.
///
/// Matching is case-sensitive and preserves the complete stored name, including
/// namespace separators. Missing names return [`Error::FunctionUnavailable`];
/// multiple matches return [`Error::FunctionAmbiguous`]. This searches only the
/// supplied list; request API callers must collect all pages for binary-wide lookup.
///
/// ```
/// use gdk_api::{Function, function_list::FunctionList};
///
/// let functions = vec![Function {
///     address: 0x140001000,
///     size: 32,
///     name: "player::teleport_to".into(),
/// }];
/// let function = functions.try_from_name("player::teleport_to")?;
/// assert_eq!(function.address, 0x140001000);
/// # Ok::<(), gdk_api::Error>(())
/// ```
pub trait FunctionList {
    type Function;

    fn try_from_name(&self, name: &str) -> Result<&Self::Function>;
}

impl FunctionList for [Function] {
    type Function = Function;

    fn try_from_name(&self, name: &str) -> Result<&Function> {
        find(self, name, |function| &function.name)
    }
}

impl FunctionList for [model::Function] {
    type Function = model::Function;

    fn try_from_name(&self, name: &str) -> Result<&model::Function> {
        find(self, name, |function| &function.name)
    }
}

fn find<'a, T>(
    functions: &'a [T],
    name: &str,
    function_name: impl Fn(&T) -> &str,
) -> Result<&'a T> {
    let mut matches = functions
        .iter()
        .filter(|function| function_name(function) == name);
    let function = matches.next().ok_or(Error::FunctionUnavailable)?;
    if matches.next().is_some() {
        return Err(Error::FunctionAmbiguous);
    }
    Ok(function)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_from_name_handles_exact_missing_duplicate_and_case_sensitivity() {
        let functions = [
            Function {
                address: 0x1000,
                size: 16,
                name: "game::Tick".into(),
            },
            Function {
                address: 0x2000,
                size: 32,
                name: "dup".into(),
            },
            Function {
                address: 0x3000,
                size: 32,
                name: "dup".into(),
            },
        ];

        assert_eq!(
            functions.try_from_name("game::Tick").unwrap().address,
            0x1000
        );
        assert_eq!(
            functions.try_from_name("game::tick"),
            Err(Error::FunctionUnavailable)
        );
        assert_eq!(
            functions.try_from_name("missing"),
            Err(Error::FunctionUnavailable)
        );
        assert_eq!(
            functions.try_from_name("dup"),
            Err(Error::FunctionAmbiguous)
        );

        let model_functions = [
            model::Function {
                address: 0x4000,
                name: "init".into(),
                size: 12,
                signature: String::new(),
                external: false,
                thunk: false,
            },
            model::Function {
                address: 0x5000,
                name: "init".into(),
                size: 12,
                signature: String::new(),
                external: false,
                thunk: false,
            },
        ];
        assert_eq!(
            model_functions.try_from_name("init").unwrap_err(),
            Error::FunctionAmbiguous
        );
        assert_eq!(
            model_functions.try_from_name("INIT").unwrap_err(),
            Error::FunctionUnavailable
        );
    }
}
