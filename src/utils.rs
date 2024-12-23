
use crate::errors::ParseError;

pub struct Pair<'s> {
    key: &'s str,
    value: &'s str
}

impl<'s> Pair<'s> {
    pub fn key(&self) -> &'s str { self.key }
    pub fn value(&self) -> &'s str { self.value }
}

impl<'s> Pair<'s> {
    pub fn with_separator(s: &'s str, separator: char) -> Result<Pair<'s>, ParseError> {
        let pos = s.find(separator)
            .ok_or_else(|| ParseError(format!("Unable to find separator '{}' in string '{}'", separator, s)))?;

        Ok(Pair { key: &s[..pos], value: &s[pos + 1 ..] })
    }
}
