//! `Challenge`: one mailed code and link of email sign-in (or of an address change), with the
//! rule every `EmailRepository` applies when a code is presented, and the code format.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};

use crate::error::AuthError;
use crate::values::{ChallengeId, Email, TokenHash, UserId};

/// The 32 symbols of a code: Crockford base32, without `I`, `L`, `O`, and `U`.
pub const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Characters in a code (40 bits).
pub const CODE_CHARS: usize = 8;

/// What a challenge proves when it is redeemed, and what a [`Mail`](crate::ports::Mail) is for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Purpose {
    /// Sign in with the address (`sign_in`): code or link.
    SignIn,
    /// Confirm a new address for a signed-in account (`change`): code only.
    Change,
    /// Tell the previous address of an account that the account's address changed
    /// (`changed`): a notice without a code or link. Mails only, never a stored challenge.
    Changed,
    /// Set a new password for an account that forgot it (`recover`): code or link, mailed only
    /// to the account's verified address.
    Recover,
    /// Ask the administrators to approve or reject a pending account (`signup`): an approve and
    /// a reject link, no code. Mails only (ADR-014).
    Signup,
    /// Tell the person that their account was approved (`approved`): a notice. Mails only.
    Approved,
    /// Tell the person that their request was rejected (`rejected`): a notice. Mails only.
    Rejected,
}

impl Purpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::Change => "change",
            Self::Changed => "changed",
            Self::Recover => "recover",
            Self::Signup => "signup",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Reads the purposes a stored challenge can have (`sign_in`, `change`, `recover`).
impl FromStr for Purpose {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sign_in" => Ok(Self::SignIn),
            "change" => Ok(Self::Change),
            "recover" => Ok(Self::Recover),
            _ => Err(AuthError::validation(
                "purpose",
                "Purpose must be sign_in, change, or recover.",
            )),
        }
    }
}

/// Which open challenge a code is checked against: the newest sign-in challenge of an
/// address, the newest address change of an account, or the newest password recovery of an
/// account.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ChallengeKey {
    SignIn(Email),
    Change(UserId),
    Recover(UserId),
}

impl ChallengeKey {
    /// The text the code hash covers besides the code (and the server secret that keys it), so
    /// one precomputed table of code hashes does not serve every challenge.
    pub fn salt(&self) -> String {
        match self {
            Self::SignIn(email) => format!("sign_in:{}", email.as_str()),
            Self::Change(user) => format!("change:{user}"),
            Self::Recover(user) => format!("recover:{user}"),
        }
    }
}

/// A mailed challenge. Only hashes of the code and the token are kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub id: ChallengeId,
    pub email: Email,
    pub purpose: Purpose,
    /// The account an address change or a password recovery belongs to; `None` for sign-in.
    pub user_id: Option<UserId>,
    /// HMAC-SHA256 of the code with [`ChallengeKey::salt`], keyed by the server secret.
    pub code_hash: TokenHash,
    /// HMAC-SHA256 of the link token, keyed by the server secret.
    pub token_hash: TokenHash,
    /// Wrong codes so far.
    pub attempts: u32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Set once redeemed or superseded by a newer challenge.
    pub consumed_at: Option<DateTime<Utc>>,
}

/// What presenting a code to a challenge does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attempt {
    /// The code is right and the challenge open: it is redeemed (set `consumed_at`).
    Redeemed,
    /// The code is wrong and the challenge open: count it (`attempts + 1`).
    Failed,
    /// The challenge is used, expired, or out of attempts: change nothing.
    Spent,
}

impl Challenge {
    /// Whether the challenge can still be redeemed at `now`.
    pub fn is_open(&self, now: DateTime<Utc>, max_attempts: u32) -> bool {
        self.consumed_at.is_none() && now < self.expires_at && self.attempts < max_attempts
    }

    /// The rule repositories apply inside their transaction when a code is presented at `now`,
    /// as its hashes under each accepted secret (`code_hashes`: the current secret's, then the
    /// previous one's during a rotation). It matches when any does; every candidate is compared,
    /// each in constant time.
    pub fn attempt(
        &self,
        code_hashes: &[TokenHash],
        now: DateTime<Utc>,
        max_attempts: u32,
    ) -> Attempt {
        if !self.is_open(now, max_attempts) {
            return Attempt::Spent;
        }
        let matched = code_hashes.iter().fold(false, |matched, hash| {
            self.code_hash.matches(hash) | matched
        });
        if matched {
            Attempt::Redeemed
        } else {
            Attempt::Failed
        }
    }
}

/// A code from 32 random bytes (`random`, for example a fresh token hash): each byte picks a
/// symbol by its low five bits, which keeps the symbols uniform (256 is a multiple of 32).
pub fn code(random: &TokenHash) -> String {
    random
        .as_bytes()
        .iter()
        .take(CODE_CHARS)
        .map(|byte| char::from(CODE_ALPHABET[usize::from(byte & 31)]))
        .collect()
}

/// The code as mail shows it: `ABCD-EFGH`.
pub fn display_code(code: &str) -> String {
    let (head, tail) = code.split_at(code.len() / 2);
    format!("{head}-{tail}")
}

/// A typed code in its stored form, or `None` when it cannot be one: letter case, spaces, and
/// hyphens are ignored, `O` reads as `0`, and `I` and `L` as `1`.
pub fn read_code(input: &str) -> Option<String> {
    if input.len() > 4 * CODE_CHARS {
        return None;
    }
    let mut code = String::with_capacity(CODE_CHARS);
    for char in input.chars() {
        let char = match char.to_ascii_uppercase() {
            ' ' | '-' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        if !char.is_ascii() || !CODE_ALPHABET.contains(&(char as u8)) {
            return None;
        }
        code.push(char);
    }
    (code.len() == CODE_CHARS).then_some(code)
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    fn challenge(now: DateTime<Utc>) -> Challenge {
        Challenge {
            id: ChallengeId::generate(),
            email: Email::new("jane@example.com").expect("valid"),
            purpose: Purpose::SignIn,
            user_id: None,
            code_hash: TokenHash::new([1; 32]),
            token_hash: TokenHash::new([2; 32]),
            attempts: 0,
            created_at: now,
            expires_at: now + TimeDelta::minutes(15),
            consumed_at: None,
        }
    }

    #[test]
    fn redeems_the_right_code_while_open() {
        let now = DateTime::UNIX_EPOCH;
        let open = challenge(now);
        let right = TokenHash::new([1; 32]);
        let wrong = TokenHash::new([3; 32]);
        assert_eq!(open.attempt(&[right], now, 5), Attempt::Redeemed);
        assert_eq!(open.attempt(&[wrong], now, 5), Attempt::Failed);
        assert_eq!(open.attempt(&[], now, 5), Attempt::Failed);
        // Any accepted secret's hash redeems (a rotation in progress).
        assert_eq!(open.attempt(&[wrong, right], now, 5), Attempt::Redeemed);
        assert_eq!(open.attempt(&[right, wrong], now, 5), Attempt::Redeemed);
        let late = now + TimeDelta::minutes(15);
        assert_eq!(open.attempt(&[right], late, 5), Attempt::Spent);
        let used = Challenge {
            consumed_at: Some(now),
            ..open.clone()
        };
        assert_eq!(used.attempt(&[right], now, 5), Attempt::Spent);
        let guessed = Challenge {
            attempts: 5,
            ..open
        };
        assert_eq!(guessed.attempt(&[right], now, 5), Attempt::Spent);
    }

    #[test]
    fn codes_use_the_alphabet() {
        let code = code(&TokenHash::new([255; 32]));
        assert_eq!(code, "ZZZZZZZZ");
        let code = super::code(&TokenHash::new([33; 32]));
        assert_eq!(code, "11111111");
        assert_eq!(display_code("ABCDEFGH"), "ABCD-EFGH");
    }

    #[test]
    fn reads_typed_codes_leniently() {
        assert_eq!(read_code("abcd-efgh").as_deref(), Some("ABCDEFGH"));
        assert_eq!(read_code(" ab cd ef gh ").as_deref(), Some("ABCDEFGH"));
        assert_eq!(read_code("oOiIlL00").as_deref(), Some("00111100"));
        assert_eq!(read_code("ABCDEFG"), None);
        assert_eq!(read_code("ABCDEFGHJ"), None);
        assert_eq!(read_code("ABCDEFGU"), None);
        assert_eq!(read_code("ABCDEFG!"), None);
        assert_eq!(read_code("ÄBCDEFGH"), None);
        assert_eq!(read_code(&"-".repeat(100)), None);
    }

    #[test]
    fn purposes_round_trip() {
        for purpose in [Purpose::SignIn, Purpose::Change, Purpose::Recover] {
            assert_eq!(purpose.as_str().parse::<Purpose>().expect("known"), purpose);
        }
        assert!("other".parse::<Purpose>().is_err());
        assert!("changed".parse::<Purpose>().is_err());
    }
}
