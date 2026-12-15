//! Enrolment codes: two words from the BIP-39 English list (`words.txt`, MIT licence, from
//! github.com/bitcoin/bips, `bip-0039/english.txt`, sha256 `2f5eed53…24dbda`).
//!
//! The list was chosen for typing: its 2048 words are distinct in their first four letters, so four letters of each word
//! are enough, which matters to anyone for whom typing is hard. A word of three letters is typed whole; since such a
//! word can begin a longer one (`act`, `action`), an exact word wins before a prefix is tried.
//!
//! Two words are 22 bits. That is plenty here, because a code is good for one guess: the hub voids it after the first
//! attempt, right or wrong, and it lapses after minutes anyway. An attacker on the network gets one chance in four
//! million per enrolment, and its failure is visible as a failed enrolment.

use std::fmt;

const WORDS: &str = include_str!("words.txt");
const COUNT: usize = 2048;
pub const WORDS_PER_CODE: usize = 2;

fn words() -> impl Iterator<Item = &'static str> {
    WORDS.lines()
}

fn word(index: usize) -> &'static str {
    words().nth(index).expect("the index is below COUNT")
}

/// A code in its canonical form: whole words, lower case, joined by `-`. This exact string is the PAKE's password, so
/// two codes that a person would call the same must be equal here.
#[derive(Clone, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// A new random code.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 2 * WORDS_PER_CODE];
        aws_lc_rs::rand::fill(&mut bytes).expect("the system's random number generator works");
        // COUNT is a power of two, so masking keeps every word equally likely.
        let picked: Vec<&str> = bytes
            .chunks(2)
            .map(|b| word(usize::from(u16::from_be_bytes([b[0], b[1]])) & (COUNT - 1)))
            .collect();
        Code(picked.join("-"))
    }

    /// A code as a person typed it: words separated by `-` or spaces, any case, each word whole or its first four
    /// letters or more.
    pub fn parse(input: &str) -> Result<Self, CodeError> {
        let typed: Vec<String> = input
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if typed.len() != WORDS_PER_CODE {
            return Err(CodeError::WordCount(typed.len()));
        }
        let mut whole = Vec::with_capacity(WORDS_PER_CODE);
        for t in &typed {
            whole.push(resolve(t).ok_or_else(|| CodeError::UnknownWord(t.clone()))?);
        }
        Ok(Code(whole.join("-")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The word `typed` stands for: itself if it is a word, else the one word its first four letters begin, provided the
/// rest of what was typed agrees with that word.
fn resolve(typed: &str) -> Option<&'static str> {
    if let Some(w) = words().find(|w| *w == typed) {
        return Some(w);
    }
    if typed.len() < 4 || !typed.is_ascii() {
        return None;
    }
    words().find(|w| w.starts_with(typed))
}

// A code is a secret while it is live; keep it out of debug output and logs.
impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Code(..)")
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CodeError {
    WordCount(usize),
    UnknownWord(String),
}

impl fmt::Display for CodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeError::WordCount(n) => write!(f, "a code is {WORDS_PER_CODE} words, not {n}"),
            CodeError::UnknownWord(w) => write!(f, "{w:?} is not a word of the code's list"),
        }
    }
}

impl std::error::Error for CodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn the_list_is_what_the_module_says() {
        let all: Vec<&str> = words().collect();
        assert_eq!(all.len(), COUNT);
        let prefixes: HashSet<&str> = all.iter().map(|w| &w[..w.len().min(4)]).collect();
        assert_eq!(prefixes.len(), COUNT, "four letters pick out every word");
    }

    #[test]
    fn a_generated_code_parses_back_to_itself() {
        for _ in 0..100 {
            let code = Code::generate();
            assert_eq!(Code::parse(code.as_str()).unwrap(), code);
        }
    }

    #[test]
    fn four_letters_a_whole_short_word_or_any_case_will_do() {
        let canonical = Code::parse("action-zoo").unwrap();
        assert_eq!(canonical.as_str(), "action-zoo");
        for typed in ["acti zoo", "ACTION-Zoo", "  actio   zoo ", "action-zoo"] {
            assert_eq!(Code::parse(typed).unwrap(), canonical, "{typed:?}");
        }
        assert_eq!(
            Code::parse("act zoo").unwrap().as_str(),
            "act-zoo",
            "a whole short word is itself"
        );
    }

    #[test]
    fn a_mistyped_code_is_refused_not_guessed() {
        assert_eq!(Code::parse("act"), Err(CodeError::WordCount(1)));
        assert_eq!(Code::parse("acx zoo"), Err(CodeError::UnknownWord("acx".into())));
        assert_eq!(
            Code::parse("actionx zoo"),
            Err(CodeError::UnknownWord("actionx".into())),
            "letters past the fourth must agree with the word"
        );
        assert_eq!(Code::parse("ac zoo"), Err(CodeError::UnknownWord("ac".into())));
        // Three letters begin several words (access, accident, account…); none is picked.
        assert_eq!(Code::parse("acc zoo"), Err(CodeError::UnknownWord("acc".into())));
    }

    #[test]
    fn a_code_stays_out_of_debug_output() {
        assert_eq!(format!("{:?}", Code::parse("act zoo").unwrap()), "Code(..)");
    }
}
