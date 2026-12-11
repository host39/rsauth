//! The text of the mails email sign-in and password recovery send: generic, naming the product
//! only when one is configured, with every inserted value escaped in the HTML body. Applications
//! that want their own wording render it from the raw parts of [`Mail`] (code, link, purpose).

use chrono::TimeDelta;

use crate::config::EmailConfig;
use crate::entities::{Purpose, display_code};
use crate::ports::Mail;
use crate::values::Email;

/// The mail for a challenge with `code` (and `link`, for sign-in and recovery) to `to`.
pub(crate) fn compose(
    config: &EmailConfig,
    to: Email,
    purpose: Purpose,
    code: &str,
    link: Option<String>,
) -> Mail {
    let code = display_code(code);
    let lifetime = minutes(config.ttl());
    let product = config.product();
    let (subject, intro, closing) = match purpose {
        Purpose::Change => (
            match product {
                Some(product) => format!("Confirm your email address for {product}"),
                None => "Confirm your email address".to_owned(),
            },
            match product {
                Some(product) => {
                    format!("Use this code to confirm your email address for {product}:")
                }
                None => "Use this code to confirm your email address:".to_owned(),
            },
            format!(
                "The code works once and expires in {lifetime}. If you did not ask for this, you \
                 can ignore this email."
            ),
        ),
        Purpose::Recover => (
            match product {
                Some(product) => format!("Reset your password for {product}"),
                None => "Reset your password".to_owned(),
            },
            match product {
                Some(product) => {
                    format!("Use this code to set a new password for {product}:")
                }
                None => "Use this code to set a new password:".to_owned(),
            },
            format!(
                "The code and the link work once and expire in {lifetime}. If you did not ask \
                 to reset your password, you can ignore this email: your password stays as it \
                 is."
            ),
        ),
        _ => (
            match product {
                Some(product) => format!("Your sign-in code for {product}"),
                None => "Your sign-in code".to_owned(),
            },
            match product {
                Some(product) => format!("Use this code to sign in to {product}:"),
                None => "Use this code to sign in:".to_owned(),
            },
            format!(
                "The code and the link work once and expire in {lifetime}. If you did not ask \
                 to sign in, you can ignore this email."
            ),
        ),
    };
    let mut text = format!("{intro}\n\n{code}\n\n");
    let mut html = format!(
        "<!DOCTYPE html>\n<html>\n<body>\n<p>{}</p>\n<p style=\"font-size: 24px; font-weight: \
         bold; letter-spacing: 4px;\">{}</p>\n",
        escape(&intro),
        escape(&code)
    );
    if let Some(link) = &link {
        let (action, anchor) = match purpose {
            Purpose::Recover => ("set a new password", "set a new password with this link"),
            _ => ("sign in", "sign in with this link"),
        };
        text.push_str(&format!("Or open this link to {action}:\n{link}\n\n"));
        html.push_str(&format!(
            "<p>Or <a href=\"{}\">{anchor}</a>.</p>\n",
            escape(link)
        ));
    }
    text.push_str(&closing);
    text.push('\n');
    html.push_str(&format!("<p>{}</p>\n</body>\n</html>\n", escape(&closing)));
    Mail {
        to,
        subject,
        text,
        html,
        code,
        link,
        purpose,
        reject: None,
    }
}

/// "1 minute", "15 minutes".
fn minutes(ttl: TimeDelta) -> String {
    match ttl.num_minutes() {
        1 => "1 minute".to_owned(),
        count => format!("{count} minutes"),
    }
}

/// The notice to the previous address `to` of an account whose address changed to `new` (shown
/// masked): no code, no link.
pub(crate) fn notice(config: &EmailConfig, to: Email, new: &Email) -> Mail {
    let subject = match config.product() {
        Some(product) => format!("Your email address for {product} was changed"),
        None => "Your email address was changed".to_owned(),
    };
    let account = match config.product() {
        Some(product) => format!("your {product} account"),
        None => "your account".to_owned(),
    };
    let body = format!(
        "The email address of {account} was changed from this address to {}. Sign-in codes and \
         links now go to the new address.",
        new.masked()
    );
    let closing = "If you did not make this change, contact the administrator right away.";
    let text = format!("{body}\n\n{closing}\n");
    let html = format!(
        "<!DOCTYPE html>\n<html>\n<body>\n<p>{}</p>\n<p>{}</p>\n</body>\n</html>\n",
        escape(&body),
        escape(closing)
    );
    Mail {
        to,
        subject,
        text,
        html,
        code: String::new(),
        link: None,
        purpose: Purpose::Changed,
        reject: None,
    }
}

/// `value` with the characters HTML gives meaning to replaced by entities.
pub(crate) fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for char in value.chars() {
        match char {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

    fn email() -> Email {
        Email::new("jane@example.com").expect("valid")
    }

    #[test]
    fn sign_in_mail_has_the_code_and_the_link() {
        let config = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .build()
            .expect("valid");
        let link = config.link("tok");
        let mail = compose(&config, email(), Purpose::SignIn, "ABCDEFGH", Some(link));
        assert_eq!(mail.to(), "jane@example.com");
        assert_eq!(mail.subject(), "Your sign-in code");
        assert_eq!(mail.code(), "ABCD-EFGH");
        assert_eq!(
            mail.link(),
            Some("https://app.example/auth/email#token=tok")
        );
        assert!(mail.text().contains("ABCD-EFGH"));
        assert!(
            mail.text()
                .contains("https://app.example/auth/email#token=tok")
        );
        assert!(mail.text().contains("15 minutes"));
        assert!(
            mail.html()
                .contains("href=\"https://app.example/auth/email#token=tok\"")
        );
        let debug = format!("{mail:?}");
        assert!(!debug.contains("ABCD") && !debug.contains("tok") && !debug.contains("jane@"));
    }

    #[test]
    fn names_the_product_and_escapes_it() {
        let config = EmailConfig::builder("https://app.example/auth/email?a=1", TEST_SECRET)
            .product("A <b> & \"c\"")
            .build()
            .expect("valid");
        let link = config.link("tok");
        let mail = compose(&config, email(), Purpose::SignIn, "ABCDEFGH", Some(link));
        assert_eq!(mail.subject(), "Your sign-in code for A <b> & \"c\"");
        assert!(mail.html().contains("A &lt;b&gt; &amp; &quot;c&quot;"));
        assert!(mail.html().contains("?a=1#token=tok"));
        assert!(!mail.html().contains("<b>"));
    }

    #[test]
    fn recovery_mail_has_the_code_and_the_recovery_link() {
        let config = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .product("Example")
            .recovery("https://app.example/auth/reset")
            .build()
            .expect("valid");
        let link = config.recovery_link("tok");
        let mail = compose(&config, email(), Purpose::Recover, "ABCDEFGH", link);
        assert_eq!(mail.purpose(), Purpose::Recover);
        assert_eq!(mail.subject(), "Reset your password for Example");
        assert_eq!(mail.code(), "ABCD-EFGH");
        assert_eq!(
            mail.link(),
            Some("https://app.example/auth/reset#token=tok")
        );
        assert!(mail.text().contains("set a new password"));
        assert!(!mail.text().contains("sign in"));
        assert!(mail.html().contains("set a new password with this link"));
        assert!(mail.text().contains("15 minutes"));
    }

    #[test]
    fn change_mail_has_a_code_only() {
        let config = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .build()
            .expect("valid");
        let mail = compose(&config, email(), Purpose::Change, "ABCDEFGH", None);
        assert_eq!(mail.subject(), "Confirm your email address");
        assert_eq!(mail.link(), None);
        assert!(!mail.text().contains("http"));
    }

    #[test]
    fn change_notice_masks_the_new_address_and_has_no_secret() {
        let config = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .product("Example")
            .build()
            .expect("valid");
        let new = Email::new("john@example.org").expect("valid");
        let mail = notice(&config, email(), &new);
        assert_eq!(mail.to(), "jane@example.com");
        assert_eq!(mail.purpose(), Purpose::Changed);
        assert_eq!(mail.subject(), "Your email address for Example was changed");
        assert_eq!(mail.code(), "");
        assert_eq!(mail.link(), None);
        assert!(mail.text().contains("j***@example.org"));
        assert!(!mail.text().contains("john@") && !mail.html().contains("john@"));
    }
}
