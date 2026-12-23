//! Email sending implementations: log-to-tracing (dev) and Gmail SMTP (prod).

use app::auth::{BoxFuture, EmailSender};
use app::error::AppError;

// ---------------------------------------------------------------------------
// Log sender (EMAIL_MODE=log)
// ---------------------------------------------------------------------------

/// Dev-mode email sender: writes OTP codes to the tracing log instead of SMTP.
#[derive(Clone)]
pub struct LogEmailSender;

impl EmailSender for LogEmailSender {
    fn send_otp_email<'a>(
        &'a self,
        to: &'a str,
        otp_code: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            tracing::info!(
                to = %to,
                otp_code = %otp_code,
                purpose = %purpose,
                "📧 [DEV] OTP email (not sent — set EMAIL_MODE=smtp for real email)",
            );
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// SMTP sender (EMAIL_MODE=smtp)
// ---------------------------------------------------------------------------

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::header::ContentType,
    transport::smtp::authentication::Credentials,
};

/// Production email sender via Gmail SMTP with App Password.
///
/// Configure: SMTP_USERNAME, SMTP_PASSWORD (Gmail App Password), EMAIL_FROM.
pub struct SmtpEmailSender {
    mailer: AsyncSmtpTransport<Tokio1Executor>,
    from: String,
}

impl SmtpEmailSender {
    /// Build with Gmail SMTP settings (smtp.gmail.com:587 STARTTLS).
    pub fn new(username: &str, password: &str, from: &str) -> Result<Self, String> {
        let creds = Credentials::new(username.to_string(), password.to_string());
        let mailer = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("smtp.gmail.com")
            .map_err(|e| format!("SMTP relay setup failed: {e}"))?
            .credentials(creds)
            .build();
        Ok(Self {
            mailer,
            from: from.to_string(),
        })
    }
}

impl EmailSender for SmtpEmailSender {
    fn send_otp_email<'a>(
        &'a self,
        to: &'a str,
        otp_code: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            let (subject, body) = email_content(otp_code, purpose);

            let message = Message::builder()
                .from(
                    self.from
                        .parse()
                        .map_err(|_| AppError::Internal("invalid FROM address".into()))?,
                )
                .to(to
                    .parse()
                    .map_err(|_| AppError::Internal("invalid recipient address".into()))?)
                .subject(subject)
                .header(ContentType::TEXT_PLAIN)
                .body(body)
                .map_err(|e| AppError::Internal(format!("email build failed: {e}")))?;

            self.mailer
                .send(message)
                .await
                .map_err(|e| AppError::Internal(format!("SMTP send failed: {e}")))?;

            Ok(())
        })
    }
}

fn email_content(otp_code: &str, purpose: &str) -> (&'static str, String) {
    match purpose {
        "password_reset" => (
            "Reset your TraceStack password",
            format!(
                "Your TraceStack password-reset code is: {otp_code}\n\nThis code expires in 10 minutes.\n\nIf you did not request a password reset, you can safely ignore this email."
            ),
        ),
        _ => (
            "Your TraceStack verification code",
            format!(
                "Your TraceStack verification code is: {otp_code}\n\nThis code expires in 10 minutes.\n\nIf you did not create an account, you can safely ignore this email."
            ),
        ),
    }
}
