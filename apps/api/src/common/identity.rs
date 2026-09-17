/// Returns the canonical display value for an authenticated user.
///
/// This helper intentionally never trims, splits, infers, or persists names.
/// The values are only combined when both structured fields are present; an
/// existing legacy `name` is used as a compatibility fallback.
pub fn display_name(
    first_name: Option<&str>,
    last_name: Option<&str>,
    legacy_name: Option<&str>,
) -> Option<String> {
    match (
        first_name.filter(|value| !value.is_empty()),
        last_name.filter(|value| !value.is_empty()),
    ) {
        (Some(first), Some(last)) => Some(format!("{first} {last}")),
        (Some(first), None) => Some(first.to_string()),
        (None, Some(last)) => Some(last.to_string()),
        (None, None) => legacy_name
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::display_name;

    #[test]
    fn prefers_structured_names_without_rewriting_them() {
        assert_eq!(
            display_name(Some(" Juan"), Some("Pérez  "), Some("Legacy")),
            Some(" Juan Pérez  ".into())
        );
        assert_eq!(
            display_name(Some("Ли"), None, Some("Legacy")),
            Some("Ли".into())
        );
        assert_eq!(
            display_name(None, Some("García"), Some("Legacy")),
            Some("García".into())
        );
    }

    #[test]
    fn falls_back_to_legacy_name_only_when_structured_values_are_absent() {
        assert_eq!(
            display_name(None, None, Some("Legacy User")),
            Some("Legacy User".into())
        );
        assert_eq!(
            display_name(Some(""), Some(""), Some("Legacy User")),
            Some("Legacy User".into())
        );
        assert_eq!(display_name(None, None, None), None);
    }
}
