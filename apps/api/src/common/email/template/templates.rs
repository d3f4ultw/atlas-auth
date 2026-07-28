//! Template strings and rendering functions for email verification
//! and password-reset emails.
//!
//! Each public function returns a `(subject, plain_body, html_body)`
//! triple.  HTML bodies follow strict rules:
//!
//! - No CSS, no `style` attributes, no images, no colours, no layout
//!   tables, no buttons.
//! - Semantic markup only: `<p>`, `<strong>`, `<pre>`, `<code>`,
//!   `<hr>`, `<small>`.
//! - Every dynamic value is HTML-escaped via [`html_escape`] before
//!   interpolation.
//! - Valid HTML5 document: `<!DOCTYPE html>`, `<html lang="en">`,
//!   `<meta charset="utf-8">`, `<meta name="viewport">`, `<title>`.

use super::context::{html_escape, EmailVerificationContext, PasswordResetContext};

// ── Subject lines (static — no application name for mobile brevity) ──

const SUBJECT_VERIFICATION: &str = "Verify your email address";
const SUBJECT_PASSWORD_RESET: &str = "Reset your password";

// ── Static security / ignore text ──

const IGNORE_VERIFICATION: &str =
    "If you did not request this code, you can safely ignore this email. \
     No changes have been made to your account.";

const IGNORE_PASSWORD_RESET: &str =
    "If you did not request a password reset, you can safely ignore this email. \
     Your password will remain unchanged.";

// ── User-name fallback ──

/// Returns `user_name` when `Some`, otherwise `"there"`.
fn user_name_or_there(user_name: Option<&str>) -> &str {
    user_name.unwrap_or("there")
}

// ── Email Verification ─────────────────────────────────────────────

/// Renders the email-verification template.
///
/// Returns `(subject, plain_text_body, html_body)`.  Every dynamic
/// value in the HTML body is passed through [`html_escape`] first.
pub fn render_verification_email(ctx: &EmailVerificationContext) -> (String, String, String) {
    let name = user_name_or_there(ctx.user_name);
    let subject = SUBJECT_VERIFICATION.to_string();

    // ── Plain text ──
    let plain = format!(
        "{subject}\n\
         \n\
         Hi {name},\n\
         \n\
         Use the verification code below to confirm your email address \
         for {app_name}.\n\
         \n\
         Code: {code}\n\
         \n\
         This code expires in {expiry} minutes.\n\
         \n\
         {ignore}\n\
         \n\
         — {app_name}",
        app_name = ctx.application_name,
        code = ctx.verification_code,
        expiry = ctx.expires_in_minutes,
        ignore = IGNORE_VERIFICATION,
    );

    // ── HTML ── (every dynamic value escaped)
    let app_name_esc = html_escape(ctx.application_name);
    let code_esc = html_escape(ctx.verification_code);
    let name_esc = html_escape(name);
    let expiry = ctx.expires_in_minutes;

    let html = format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n\
         <title>{subject}</title>\n\
         </head>\n\
         <body>\n\
         <p>Hi {name_esc},</p>\n\
         <p>Use the verification code below to confirm your email address \
         for <strong>{app_name_esc}</strong>.</p>\n\
         <pre><code>{code_esc}</code></pre>\n\
         <p>This code expires in <strong>{expiry} minutes</strong>.</p>\n\
         <hr>\n\
         <p><small>{ignore_esc}</small></p>\n\
         <p><small>— {app_name_esc}</small></p>\n\
         </body>\n\
         </html>",
        ignore_esc = html_escape(IGNORE_VERIFICATION),
    );

    (subject, plain, html)
}

// ── Password Reset ─────────────────────────────────────────────────

/// Renders the password-reset template.
///
/// Returns `(subject, plain_text_body, html_body)`.  Every dynamic
/// value in the HTML body is passed through [`html_escape`] first.
pub fn render_password_reset_email(ctx: &PasswordResetContext) -> (String, String, String) {
    let name = user_name_or_there(ctx.user_name);
    let subject = SUBJECT_PASSWORD_RESET.to_string();

    // ── Plain text ──
    let plain = format!(
        "{subject}\n\
         \n\
         Hi {name},\n\
         \n\
         We received a request to reset the password for your \
         {app_name} account.\n\
         \n\
         Code: {code}\n\
         \n\
         This code expires in {expiry} minutes.\n\
         \n\
         {ignore}\n\
         \n\
         — {app_name}",
        app_name = ctx.application_name,
        code = ctx.reset_code,
        expiry = ctx.expires_in_minutes,
        ignore = IGNORE_PASSWORD_RESET,
    );

    // ── HTML ── (every dynamic value escaped)
    let app_name_esc = html_escape(ctx.application_name);
    let code_esc = html_escape(ctx.reset_code);
    let name_esc = html_escape(name);
    let expiry = ctx.expires_in_minutes;

    let html = format!(
        "<!DOCTYPE html>\n\
         <html lang=\"en\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n\
         <title>{subject}</title>\n\
         </head>\n\
         <body>\n\
         <p>Hi {name_esc},</p>\n\
         <p>We received a request to reset the password for your \
         <strong>{app_name_esc}</strong> account.</p>\n\
         <pre><code>{code_esc}</code></pre>\n\
         <p>This code expires in <strong>{expiry} minutes</strong>.</p>\n\
         <hr>\n\
         <p><small>{ignore_esc}</small></p>\n\
         <p><small>— {app_name_esc}</small></p>\n\
         </body>\n\
         </html>",
        ignore_esc = html_escape(IGNORE_PASSWORD_RESET),
    );

    (subject, plain, html)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── html_escape unit tests ─────────────────────────────────

    #[test]
    fn html_escape_replaces_ampersand() {
        assert_eq!(html_escape("a & b"), "a &amp; b");
    }

    #[test]
    fn html_escape_replaces_angle_brackets() {
        assert_eq!(html_escape("<tag>"), "&lt;tag&gt;");
    }

    #[test]
    fn html_escape_replaces_double_quote() {
        assert_eq!(html_escape("\"quoted\""), "&quot;quoted&quot;");
    }

    #[test]
    fn html_escape_replaces_single_quote() {
        assert_eq!(html_escape("it's"), "it&#x27;s");
    }

    #[test]
    fn html_escape_replaces_all_special_chars_together() {
        assert_eq!(
            html_escape("<b>\"name\" & 'it'"),
            "&lt;b&gt;&quot;name&quot; &amp; &#x27;it&#x27;"
        );
    }

    // ── User-name fallback tests ───────────────────────────────

    #[test]
    fn user_name_fallback_to_there_when_none() {
        assert_eq!(user_name_or_there(None), "there");
    }

    #[test]
    fn user_name_fallback_uses_name_when_some() {
        assert_eq!(user_name_or_there(Some("Jane")), "Jane");
    }

    // ── Verification email tests ───────────────────────────────

    fn verification_context(name: Option<&str>) -> EmailVerificationContext<'_> {
        EmailVerificationContext {
            user_email: "user@example.com",
            user_name: name,
            verification_code: "AB12cd34",
            expires_in_minutes: 15,
            application_name: "AdvancedAuth",
        }
    }

    #[test]
    fn verification_subject_is_static() {
        let (subject, _, _) = render_verification_email(&verification_context(None));
        assert_eq!(subject, "Verify your email address");
    }

    #[test]
    fn verification_plain_contains_code() {
        let (_, plain, _) = render_verification_email(&verification_context(Some("Jane")));
        assert!(
            plain.contains("AB12cd34"),
            "plain body missing code: {plain}"
        );
    }

    #[test]
    fn verification_plain_contains_app_name() {
        let (_, plain, _) = render_verification_email(&verification_context(None));
        assert!(plain.contains("AdvancedAuth"));
    }

    #[test]
    fn verification_plain_contains_expiry() {
        let (_, plain, _) = render_verification_email(&verification_context(None));
        assert!(plain.contains("15 minutes"));
    }

    #[test]
    fn verification_name_fallback_to_there_in_plain() {
        let (_, plain, _) = render_verification_email(&verification_context(None));
        assert!(plain.contains("Hi there,"));
    }

    #[test]
    fn verification_name_present_in_plain() {
        let (_, plain, _) = render_verification_email(&verification_context(Some("Jane")));
        assert!(plain.contains("Hi Jane,"));
    }

    #[test]
    fn verification_html_escapes_dynamic_values() {
        // Give a name containing HTML metacharacters.
        let ctx = EmailVerificationContext {
            user_name: Some("<b>Evil</b>"),
            application_name: "App & Co",
            ..verification_context(None)
        };
        let (_, _, html) = render_verification_email(&ctx);
        assert!(html.contains("&lt;b&gt;Evil&lt;/b&gt;"));
        assert!(html.contains("App &amp; Co"));
        // The raw metacharacters must NOT appear unescaped.
        assert!(!html.contains("<b>"));
        assert!(!html.contains("App & Co"));
    }

    #[test]
    fn verification_html_escapes_code() {
        let ctx = EmailVerificationContext {
            verification_code: "<bad>",
            ..verification_context(None)
        };
        let (_, _, html) = render_verification_email(&ctx);
        assert!(html.contains("&lt;bad&gt;"));
        assert!(!html.contains("<bad>"));
    }

    #[test]
    fn verification_html_contains_no_style_attr() {
        let (_, _, html) = render_verification_email(&verification_context(None));
        assert!(
            !html.contains("style="),
            "HTML contains forbidden style=: {html}"
        );
    }

    #[test]
    fn verification_html_contains_no_img_tag() {
        let (_, _, html) = render_verification_email(&verification_context(None));
        assert!(
            !html.contains("<img"),
            "HTML contains forbidden <img: {html}"
        );
    }

    // ── Password reset email tests ─────────────────────────────

    fn reset_context(name: Option<&str>) -> PasswordResetContext<'_> {
        PasswordResetContext {
            user_email: "user@example.com",
            user_name: name,
            reset_code: "38472915",
            expires_in_minutes: 15,
            application_name: "AdvancedAuth",
        }
    }

    #[test]
    fn reset_subject_is_static() {
        let (subject, _, _) = render_password_reset_email(&reset_context(None));
        assert_eq!(subject, "Reset your password");
    }

    #[test]
    fn reset_plain_contains_code() {
        let (_, plain, _) = render_password_reset_email(&reset_context(Some("Jane")));
        assert!(
            plain.contains("38472915"),
            "plain body missing code: {plain}"
        );
    }

    #[test]
    fn reset_plain_contains_app_name() {
        let (_, plain, _) = render_password_reset_email(&reset_context(None));
        assert!(plain.contains("AdvancedAuth"));
    }

    #[test]
    fn reset_plain_contains_expiry() {
        let (_, plain, _) = render_password_reset_email(&reset_context(None));
        assert!(plain.contains("15 minutes"));
    }

    #[test]
    fn reset_name_fallback_to_there_in_plain() {
        let (_, plain, _) = render_password_reset_email(&reset_context(None));
        assert!(plain.contains("Hi there,"));
    }

    #[test]
    fn reset_html_contains_no_style_attr() {
        let (_, _, html) = render_password_reset_email(&reset_context(None));
        assert!(
            !html.contains("style="),
            "HTML contains forbidden style=: {html}"
        );
    }

    #[test]
    fn reset_html_contains_no_img_tag() {
        let (_, _, html) = render_password_reset_email(&reset_context(None));
        assert!(
            !html.contains("<img"),
            "HTML contains forbidden <img: {html}"
        );
    }
}
