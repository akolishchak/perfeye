//! Structured names for explicitly selected instruction addresses.

/// How a resolved name relates to the requested address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolMatch {
    /// A function name was supplied by the symbol backend.
    Function,
    /// Only the nearest preceding function is known.
    Nearest,
    /// The module is known, but the function is unresolved.
    Module,
    /// Backend marker for the trace collector's own stack capture.
    Capture,
}

/// Symbol information returned in the same order as address requests.
#[derive(Clone, Debug)]
pub struct Symbol {
    /// Loaded module name, when available.
    pub module: Option<String>,
    /// Function name, without the module prefix.
    pub function: Option<String>,
    /// Source file and line as supplied by the debug information.
    pub source: Option<String>,
    /// Address displacement for a nearest function or unresolved module.
    pub displacement: Option<u64>,
    /// Whether the function, a nearby symbol, or only the module was found.
    pub matched: SymbolMatch,
    pub(crate) qualified: bool,
}
impl Symbol {
    /// A function without a source location. An existing `module!` prefix is preserved for display.
    pub fn function(module: &str, name: impl Into<String>) -> Self {
        let name = name.into();
        let (function, qualified) = match name
            .strip_prefix(module)
            .and_then(|rest| rest.strip_prefix('!'))
        {
            Some(function) => (function.to_owned(), true),
            None => (name, false),
        };
        Self {
            module: (!module.is_empty()).then(|| module.to_owned()),
            function: Some(function),
            source: None,
            displacement: None,
            matched: SymbolMatch::Function,
            qualified,
        }
    }
    /// A known module with no function name for this address.
    pub fn module(module: &str, offset: u64) -> Self {
        Self {
            function: None,
            displacement: Some(offset),
            matched: SymbolMatch::Module,
            ..Self::function(module, "")
        }
    }
    /// Function or module-relative name, including resolution quality when applicable.
    pub fn name(&self) -> String {
        if self.matched == SymbolMatch::Capture {
            return String::new();
        }
        if self.matched == SymbolMatch::Module {
            return format!(
                "{}+0x{:x} <unresolved>",
                self.module.as_deref().unwrap_or(""),
                self.displacement.unwrap_or(0)
            );
        }
        let mut name = if self.qualified {
            format!(
                "{}!{}",
                self.module.as_deref().unwrap_or(""),
                self.function.as_deref().unwrap_or("")
            )
        } else {
            self.function.clone().unwrap_or_default()
        };
        if let Some(offset) = self.displacement {
            name.push_str(&format!("+0x{offset:x} [nearest]"));
        }
        name
    }
    // Native macOS tooling supplies descriptions across its C interface.
    #[cfg(any(target_os = "macos", test))]
    // Normalize backend descriptions at the reader boundary. The public result
    // lets applications inspect names and resolution quality without parsing text.
    pub(crate) fn from_description(text: String) -> Self {
        let (name, rest) = text.split_once(" (in ").unwrap_or((&text, ""));
        let (module, source) = match rest.rsplit_once(") (") {
            Some((module, source)) => (module, source.strip_suffix(')').map(str::to_owned)),
            None => (rest.strip_suffix(')').unwrap_or(rest), None),
        };
        let matched = if text.is_empty() {
            SymbolMatch::Capture
        } else if name.ends_with(" <unresolved>") {
            SymbolMatch::Module
        } else if name.ends_with(" [nearest]") {
            SymbolMatch::Nearest
        } else {
            SymbolMatch::Function
        };
        let name = name
            .trim_end_matches(" <unresolved>")
            .trim_end_matches(" [nearest]");
        let (name, displacement) = if matches!(matched, SymbolMatch::Module | SymbolMatch::Nearest)
        {
            name.rsplit_once("+0x")
                .and_then(|(name, offset)| {
                    u64::from_str_radix(offset, 16)
                        .ok()
                        .map(|offset| (name, Some(offset)))
                })
                .unwrap_or((name, None))
        } else {
            (name, None)
        };
        let (function, qualified) = name
            .split_once('!')
            .filter(|(prefix, _)| *prefix == module)
            .map_or((name, false), |(_, function)| (function, true));
        Self {
            module: (!module.is_empty()).then(|| module.to_owned()),
            function: (!matches!(matched, SymbolMatch::Module | SymbolMatch::Capture))
                .then(|| function.to_owned()),
            source,
            displacement,
            matched,
            qualified,
        }
    }
}
impl std::fmt::Display for Symbol {
    // Preserve the existing text adapter for consumers migrating to structured names.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.matched == SymbolMatch::Capture {
            return Ok(());
        }
        f.write_str(&self.name())?;
        if let Some(module) = &self.module {
            write!(f, " (in {module})")?;
        }
        if let Some(source) = &self.source {
            write!(f, " ({source})")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backend_names_retain_module_resolution_and_source() {
        for text in [
            "ntoskrnl.exe!KiSwapThread (in ntoskrnl.exe)",
            "app.exe!foo+0xa [nearest] (in app.exe)",
            "app.exe+0x123 <unresolved> (in app.exe)",
            "foo (in app) (main.rs:42)",
            "app(64).dll!foo (in app(64).dll) (main.cpp:10)",
            "app(64).dll!foo (in app(64).dll)",
            "",
            "unmapped",
        ] {
            let symbol = Symbol::from_description(text.into());
            assert_eq!(symbol.to_string(), text);
        }
        let symbol = Symbol::from_description("app.exe!foo+0xa [nearest] (in app.exe)".into());
        assert_eq!(symbol.function.as_deref(), Some("foo"));
        assert_eq!(symbol.module.as_deref(), Some("app.exe"));
        assert_eq!(symbol.displacement, Some(10));
        assert_eq!(symbol.matched, SymbolMatch::Nearest);
    }
}
