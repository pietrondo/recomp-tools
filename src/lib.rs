//! Small offline diagnostics for recompilation work: a PE reader, a
//! minimal x86-32 decoder and tools built on them.

pub mod pe;
pub mod x86;

/// Reads a hexadecimal number, with or without a `0x` prefix.
pub fn parse_hex(text: &str) -> Option<u32> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u32::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_numbers_are_read_with_or_without_prefix() {
        assert_eq!(parse_hex("0x10002000"), Some(0x10002000));
        assert_eq!(parse_hex("10002000"), Some(0x10002000));
        assert_eq!(parse_hex("nope"), None);
    }
}
