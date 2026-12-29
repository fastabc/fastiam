package audit

// Canonical operational audit action constants following "<module>.<resource>.<verb>" naming.
const (
	ActionAuthLogin            = "iam.auth.login"
	ActionAuthLogout           = "iam.auth.logout"
	ActionAuthRegister         = "iam.auth.register"
	ActionAuthRegisterByInvite = "iam.auth.register_by_invite"
	ActionAuthChangePassword   = "iam.auth.change_password"
	ActionAuthResetPassword    = "iam.auth.reset_password"

	ActionTOTPEnable         = "iam.totp.enable"
	ActionTOTPDisable        = "iam.totp.disable"
	ActionTOTPAdminReset     = "iam.totp.admin_reset"
	ActionTOTPRecoveryRedeem = "iam.totp.recovery_redeem"

	ActionOAuthProvision = "iam.oauth.provision"
	ActionOAuthLink      = "iam.oauth.link"
	ActionOAuthUnlink    = "iam.oauth.unlink"
	ActionLDAPProvision  = "iam.ldap.provision"

	ActionSystemBootstrap      = "iam.system.bootstrap"
	ActionAccountResetPassword = "iam.account.reset_password"
	ActionAccountResetLink     = "iam.account.reset_link"
	ActionAccountUnlock        = "iam.account.unlock"
	ActionAccountUpdateProfile = "iam.account.update_profile"

	ActionTokenIssue  = "iam.token.issue"
	ActionTokenRevoke = "iam.token.revoke"

	ActionInvitationCreate  = "iam.invitation.create"
	ActionInvitationReissue = "iam.invitation.reissue"
	ActionInvitationRevoke  = "iam.invitation.revoke"
	ActionInvitationAccept  = "iam.invitation.accept"

	ActionClientCredentialsIssue = "iam.client_credentials.issue"
	ActionOIDCCodeExchange       = "iam.oidc.exchange_code"

	ActionRealmCreate = "iam.realm.create"
	ActionRealmUpdate = "iam.realm.update"
	ActionRealmDelete = "iam.realm.delete"

	ActionClientCreate = "iam.client.create"
	ActionClientUpdate = "iam.client.update"
	ActionClientDelete = "iam.client.delete"

	ActionIdPUpsert = "iam.idp.upsert"
	ActionIdPDelete = "iam.idp.delete"
)
