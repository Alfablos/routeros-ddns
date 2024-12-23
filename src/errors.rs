use std::fmt::{Display, Formatter};

#[derive(Debug)]
pub struct ParseError(pub(crate) String);

impl ParseError {
    pub fn new(s: String) -> ParseError {
        Self(s)
    }
}

impl Display for ParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {}
