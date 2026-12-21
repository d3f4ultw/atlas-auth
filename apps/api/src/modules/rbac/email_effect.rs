//! Sealed durable administrative email acceptance on the supervisor connection
use super::*;

struct EmailEffect<'a> {
    state: &'a AppState,
    operation: SensitiveOperation,
    expected: &'a ExpectedTarget,
    identity_checked: &'a AtomicBool,
}
impl sealed::Sealed for EmailEffect<'_> {}
impl GuardedEffect for EmailEffect<'_> {
    fn operation(&self) -> SensitiveOperation {
        self.operation
    }
    fn proof_consumption_available(&self) -> bool {
        self.operation.configured_available(self.state)
    }
    fn expected_target(&self) -> Option<&ExpectedTarget> {
        Some(self.expected)
    }
    fn identity_marker(&self) -> Option<&AtomicBool> {
        Some(self.identity_checked)
    }
    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        _: usize,
    ) -> GuardedResult<RequiredAudit> {
        if !self.operation.configured_available(self.state) {
            return Err(AppError::Unavailable("administrative email unavailable".into()).into());
        }
        let recovery = matches!(
            self.operation,
            SensitiveOperation::SendPasswordRecoveryEmail
        );
        let (token, email) = if recovery {
            let prepared = crate::modules::password_reset::administrative::prepare(
                self.state,
                &mut guard.transaction,
                guard.target_id,
            )
            .await?;
            (prepared.token_id, prepared.email)
        } else {
            let prepared = crate::modules::email_verification::administrative::prepare(
                self.state,
                &mut guard.transaction,
                guard.target_id,
            )
            .await?;
            (prepared.token_id, prepared.email)
        };
        let bytes = serde_json::to_vec(
            &crate::modules::rbac::email_worker::EmailPayload::from_email(email),
        )
        .map_err(|_| AppError::Internal("administrative payload encoding failed".into()))?;
        let key = crate::common::crypto::outbox::parse_key(
            self.state.config.email_outbox_encryption_key.expose(),
        )?;
        let (nonce, ciphertext) =
            crate::common::crypto::outbox::encrypt(&key, &bytes, guard.proof_id.as_bytes())?;
        sqlx::query("INSERT INTO administrative_email_intents (operation_id,target_user_id,kind,recovery_token_id,verification_token_id,key_version,nonce,ciphertext,message_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(guard.proof_id).bind(guard.target_id).bind(if recovery { "password_recovery" } else { "email_verification" }).bind(recovery.then_some(token)).bind((!recovery).then_some(token)).bind(crate::common::crypto::outbox::KEY_VERSION).bind(nonce.as_slice()).bind(ciphertext).bind(format!("<{}@administrative.atlas.invalid>",guard.proof_id)).execute(&mut *guard.transaction).await.map_err(|error| {
                if error.as_database_error().is_some_and(|db| db.code().as_deref()==Some("23505") && matches!(db.constraint(),Some("administrative_email_intents_pkey" | "administrative_email_intents_message_id_key"))) { GuardedError::OperationConflict } else { GuardedError::Database(error) }
            })?;
        Ok(RequiredAudit::Email { recovery })
    }
}

pub(crate) async fn execute_email(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
    proof_id: Uuid,
    proof_secret: &str,
    operation_id: Uuid,
    identity_checked: &AtomicBool,
) -> Result<Uuid, MutationError> {
    if operation_id.is_nil()
        || operation_id != proof_id
        || !matches!(
            operation,
            SensitiveOperation::SendPasswordRecoveryEmail
                | SensitiveOperation::ResendEmailVerification
        )
    {
        return Err(AppError::Validation("invalid administrative operation".into()).into());
    }
    let effect = EmailEffect {
        state,
        operation,
        expected,
        identity_checked,
    };
    run_guarded_for_principal(
        GuardedPrincipal::Borrowed {
            state,
            connection,
            access_token,
        },
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
    .map_err(GuardedError::into_mutation)
}
