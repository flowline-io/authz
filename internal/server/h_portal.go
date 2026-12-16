// Package handlers implements handlers for each route group.
package server

import (
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	entuser "authz/internal/ent/user"
	"authz/internal/ent/webauthncredential"
	"authz/internal/store"
	"authz/internal/views/portal"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/session"
	"authz/pkg/notify"
)

type Portal struct{ App *App }

func NewPortal(a *App) *Portal { return &Portal{App: a} }

func (h *Portal) state(c fiber.Ctx) *session.SessionState {
	s, _ := c.Locals("ac.session").(*session.SessionState)
	return s
}

func (h *Portal) token(c fiber.Ctx) string {
	s, _ := c.Locals("ac.session_token").(string)
	return s
}

func (h *Portal) sid(c fiber.Ctx) string {
	s, _ := c.Locals("ac.session_id").(string)
	return s
}

func (h *Portal) ip(c fiber.Ctx) string {
	s, _ := c.Locals("ac.client_ip").(string)
	if s == "" {
		return c.IP()
	}
	return s
}

func rdOf(c fiber.Ctx) string {
	if v := c.FormValue("rd"); v != "" {
		return v
	}
	return c.Query("rd")
}

func withRD(path, rd string) string {
	if rd == "" {
		return path
	}
	return path + "?rd=" + urlEscape(rd)
}

func urlEscape(s string) string {
	r := strings.NewReplacer("%", "%25", " ", "%20", "&", "%26", "?", "%3F", "#", "%23", "+", "%2B", "=", "%3D")
	_ = r
	return queryEscape(s)
}

func (h *Portal) audit(c fiber.Ctx, action string, s *session.SessionState, username string, status int) {
	e := store.AuditEntry{ActionType: "auth", Action: action, ActorUsername: username, StatusCode: status, ClientIP: h.ip(c)}
	if s != nil {
		e.ActorUserID, e.ActorUsername, e.AuthLevel = s.UserID, s.Username, s.AuthenticationLevel.String()
	}
	h.App.Audit.Write(e)
}

// Index /portal -> login or security center.
func (h *Portal) Index(c fiber.Ctx) error {
	if h.state(c) == nil {
		return c.Redirect().To(withRD("/portal/login", c.Query("rd")))
	}
	rd := c.Query("rd")
	if rd != "" {
		return c.Redirect().To(h.App.SafeRedirect(rd, "/portal/security"))
	}
	return c.Redirect().To("/portal/security")
}

func (h *Portal) LoginPage(c fiber.Ctx) error {
	if s := h.state(c); s != nil && s.AuthenticationLevel >= session.LevelOneFactor && c.Query("prompt") != "login" {
		return c.Redirect().To(h.App.SafeRedirect(c.Query("rd"), "/portal/security"))
	}
	p := page(h.App, c, "Log in", "")
	d := viewmodel.LoginData{Page: p, RD: c.Query("rd"), PasskeyOK: true}
	for _, e := range h.App.Cfg.ExternalLogin.Providers {
		d.External = append(d.External, viewmodel.ExternalLoginOption{ID: e.ID, Name: e.DisplayName})
	}
	return Render(c, fiber.StatusOK, portal.Login(d))
}

func (h *Portal) defaultAfterLogin(s *session.SessionState) string {
	if s.UserScope == "staff" {
		return "/admin/"
	}
	return "/portal/security"
}

// Login performs 1FA login.
func (h *Portal) Login(c fiber.Ctx) error {
	a := h.App
	username := strings.TrimSpace(c.FormValue("username"))
	password := c.FormValue("password")
	remember := c.FormValue("remember") == "1"
	rd := rdOf(c)
	ip := h.ip(c)

	fail := func(msg string) error {
		p := page(a, c, "Log in", "")
		p.Flash = &viewmodel.Flash{Kind: "error", Message: msg}
		d := viewmodel.LoginData{Page: p, RD: rd, Username: username, PasskeyOK: true}
		for _, e := range a.Cfg.ExternalLogin.Providers {
			d.External = append(d.External, viewmodel.ExternalLoginOption{ID: e.ID, Name: e.DisplayName})
		}
		return Render(c, fiber.StatusUnauthorized, portal.Login(d))
	}
	if locked, err := a.Reg.IsLocked(c.Context(), ip, username); err == nil && locked {
		h.audit(c, "login_locked", nil, username, 429)
		return fail("Too many attempts. The account is temporarily locked; please try again later")
	}
	recordFail := func() {
		if locked, _ := a.Reg.Fail(c.Context(), ip, username); locked {
			_ = a.Notify.Notify(c.Context(), notify.Event{Type: "regulation_locked", Severity: "warn", Title: "Too many failed login attempts; temporarily locked", Fields: map[string]any{"username": username, "ip": ip}})
		}
	}

	u, err := a.IAM.FindUser(c.Context(), username)
	if err != nil || u == nil {
		authn.DummyVerify(password)
		recordFail()
		h.audit(c, "login_failed", nil, username, 401)
		return fail("Incorrect username or password")
	}
	ok, _ := authn.VerifyPassword(password, u.PasswordHash)
	if !ok || u.Status != entuser.StatusActive {
		recordFail()
		h.audit(c, "login_failed", nil, username, 401)
		return fail("Incorrect username or password")
	}
	_ = a.Reg.Success(c.Context(), ip, username)

	return h.completeFirstFactor(c, u, "pwd", remember, rd)
}

// completeFirstFactor creates the session after a successful first factor (password or external OAuth)
// and applies the shared post-login redirects, including the staff 2FA step-up.
func (h *Portal) completeFirstFactor(c fiber.Ctx, u *ent.User, method string, remember bool, rd string) error {
	a := h.App
	now := time.Now()
	st := &session.SessionState{
		UserID: u.ID.String(), Username: u.Username, Email: u.Email, DisplayName: u.DisplayName,
		UserScope: string(u.UserScope), Groups: store.GroupSlugs(u),
		AuthenticationLevel: session.LevelOneFactor, AuthMethods: []string{method},
		FirstFactorAt: now, KeepMeLoggedIn: remember, ClientIP: h.ip(c), UserAgent: c.Get("User-Agent"),
	}
	// Anti session fixation: destroy any existing old session first
	if old := h.token(c); old != "" {
		_ = a.Sessions.Destroy(c.Context(), old)
	}
	tok, err := a.Sessions.Create(c.Context(), st)
	if err != nil {
		return err
	}
	setCookie(a, c, tok, remember)
	if method == "pwd" {
		h.audit(c, "login_1fa", st, u.Username, 200)
	} else {
		h.audit(c, "login_1fa_"+strings.ReplaceAll(method, ":", "_"), st, u.Username, 200)
	}

	hasPasskeys, _ := a.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.UserIDEQ(u.ID)).Exist(c.Context())
	has2FA := u.MfaEnabled || hasPasskeys
	if st.UserScope == "staff" && has2FA {
		return c.Redirect().To(withRD("/portal/2fa", rd))
	}
	if rd != "" {
		return c.Redirect().To(a.SafeRedirect(rd, h.defaultAfterLogin(st)))
	}
	if st.UserScope == "staff" && !has2FA {
		return c.Redirect().To("/portal/security?flash=" + queryEscape("Please bind TOTP or a Passkey soon; otherwise you cannot access the admin console"))
	}
	return c.Redirect().To(h.defaultAfterLogin(st))
}

func (h *Portal) Logout(c fiber.Ctx) error {
	if tok := h.token(c); tok != "" {
		_ = h.App.Sessions.Destroy(c.Context(), tok)
	}
	clearCookie(h.App, c)
	return c.Redirect().To("/portal/login")
}

// StepUpPage is the 2FA / step-up page.
func (h *Portal) StepUpPage(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	rd := c.Query("rd")
	if s == nil {
		return c.Redirect().To(withRD("/portal/login", rd))
	}
	if s.AuthenticationLevel >= session.LevelTwoFactor {
		return c.Redirect().To(a.SafeRedirect(rd, h.defaultAfterLogin(s)))
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	n, _ := a.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.UserIDEQ(u.ID)).Count(c.Context())
	p := page(a, c, "Two-factor authentication", "")
	return Render(c, fiber.StatusOK, portal.StepUp(viewmodel.StepUpData{
		Page: p, RD: rd, HasWebAuthn: n > 0, HasTOTP: u.MfaEnabled && len(u.TotpSecretEncrypted) > 0,
		Preferred: string(u.Preferred2fa), RecoveryLeft: len(u.RecoveryCodesHash),
	}))
}

func (h *Portal) afterSecondFactor(c fiber.Ctx, s *session.SessionState, method string) error {
	a := h.App
	newTok, err := a.Sessions.Elevate(c.Context(), h.token(c), h.sid(c), s, method)
	if err != nil {
		return err
	}
	setCookie(a, c, newTok, s.KeepMeLoggedIn)
	h.audit(c, "login_2fa_"+method, s, s.Username, 200)
	return c.Redirect().To(a.SafeRedirect(rdOf(c), h.defaultAfterLogin(s)))
}

func (h *Portal) stepUpFail(c fiber.Ctx, s *session.SessionState, msg string) error {
	h.audit(c, "2fa_failed", s, s.Username, 401)
	return c.Redirect().To(withRD("/portal/2fa", rdOf(c)) + "&err=" + queryEscape(msg))
}

func (h *Portal) checkLocked(c fiber.Ctx, s *session.SessionState) bool {
	locked, err := h.App.Reg.IsLocked(c.Context(), h.ip(c), s.Username)
	return err == nil && locked
}

func (h *Portal) regFail(c fiber.Ctx, s *session.SessionState) {
	if locked, _ := h.App.Reg.Fail(c.Context(), h.ip(c), s.Username); locked {
		_ = h.App.Notify.Notify(c.Context(), notify.Event{Type: "regulation_locked", Severity: "warn", Title: "Too many failed two-factor attempts; temporarily locked", Fields: map[string]any{"username": s.Username}})
	}
}

// TOTP verification.
func (h *Portal) TOTP(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return c.Redirect().To("/portal/login")
	}
	if h.checkLocked(c, s) {
		return h.stepUpFail(c, s, "Too many attempts; temporarily locked")
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	secret, err := a.IAM.TOTPSecret(u)
	if err != nil || secret == "" || !u.MfaEnabled {
		return h.stepUpFail(c, s, "TOTP is not bound")
	}
	ok, err := authn.ValidateTOTP(c.Context(), a.Store.Redis, u.ID.String(), secret, c.FormValue("code"), time.Now())
	if err != nil {
		return err
	}
	if !ok {
		h.regFail(c, s)
		return h.stepUpFail(c, s, "The code is incorrect or has already been used")
	}
	_ = a.Reg.Success(c.Context(), h.ip(c), s.Username)
	return h.afterSecondFactor(c, s, "otp")
}

// Recovery verifies a recovery code.
func (h *Portal) Recovery(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return c.Redirect().To("/portal/login")
	}
	if h.checkLocked(c, s) {
		return h.stepUpFail(c, s, "Too many attempts; temporarily locked")
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	rest, ok := authn.ConsumeRecoveryCode(u.RecoveryCodesHash, c.FormValue("code"))
	if !ok {
		h.regFail(c, s)
		return h.stepUpFail(c, s, "Invalid recovery code")
	}
	if err := a.Store.Ent.User.UpdateOneID(u.ID).SetRecoveryCodesHash(rest).Exec(c.Context()); err != nil {
		return err
	}
	return h.afterSecondFactor(c, s, "recovery")
}

// ---------- WebAuthn ----------

func (h *Portal) waUser(c fiber.Ctx, s *session.SessionState) (*authn.WebAuthnUser, *ent.User, error) {
	u, err := h.App.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return nil, nil, err
	}
	stored, err := h.App.IAM.StoredCredentials(c.Context(), u.ID)
	if err != nil {
		return nil, nil, err
	}
	wu := &authn.WebAuthnUser{ID: u.ID, Name: u.Username, DisplayName: u.DisplayName}
	for _, sc := range stored {
		wu.Creds = append(wu.Creds, sc.ToWebAuthn())
	}
	return wu, u, nil
}

func (h *Portal) WebAuthnLoginBegin(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return JSON(c, 401, fiber.Map{"error": "unauthenticated"})
	}
	wu, _, err := h.waUser(c, s)
	if err != nil {
		return err
	}
	opts, sd, err := a.WebAuthn.BeginLogin(wu)
	if err != nil {
		return JSON(c, 400, fiber.Map{"error": err.Error()})
	}
	b, _ := sonic.Marshal(sd)
	if err := a.Store.Redis.PutKV(c.Context(), "wa:login:"+h.sid(c), b, authn.WebAuthnChallengeTTL); err != nil {
		return err
	}
	return JSON(c, 200, opts)
}

func (h *Portal) WebAuthnLoginFinish(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return JSON(c, 401, fiber.Map{"error": "unauthenticated"})
	}
	if h.checkLocked(c, s) {
		return JSON(c, 429, fiber.Map{"error": "Too many attempts; temporarily locked"})
	}
	raw, err := a.Store.Redis.TakeKV(c.Context(), "wa:login:"+h.sid(c)) // consume the challenge once
	if err != nil || raw == nil {
		return JSON(c, 400, fiber.Map{"error": "challenge has expired"})
	}
	var sd webauthnSession
	if err := sonic.Unmarshal(raw, &sd); err != nil {
		return err
	}
	wu, _, err := h.waUser(c, s)
	if err != nil {
		return err
	}
	cred, err := a.WebAuthn.FinishLogin(wu, sd.SessionData, c.Body())
	if err != nil {
		if cred != nil && cred.Authenticator.CloneWarning {
			_ = a.IAM.MarkCloneWarning(c.Context(), cred.ID)
			_ = a.Notify.Notify(c.Context(), notify.Event{Type: "webauthn_clone_warning", Severity: "error", Title: "WebAuthn SignCount regressed; suspected credential clone", Fields: map[string]any{"username": s.Username}})
			h.audit(c, "webauthn_clone_detected", s, s.Username, 401)
		}
		h.regFail(c, s)
		return JSON(c, 401, fiber.Map{"error": "Passkey verification failed"})
	}
	_ = a.IAM.UpdateWebAuthnSignCount(c.Context(), cred.ID, authn.FromWebAuthn(cred))
	newTok, err := a.Sessions.Elevate(c.Context(), h.token(c), h.sid(c), s, "hwk")
	if err != nil {
		return err
	}
	setCookie(a, c, newTok, s.KeepMeLoggedIn)
	h.audit(c, "login_2fa_webauthn", s, s.Username, 200)
	rd := c.Query("rd")
	return JSON(c, 200, fiber.Map{"redirect": a.SafeRedirect(rd, h.defaultAfterLogin(s))})
}

func (h *Portal) WebAuthnRegisterBegin(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return JSON(c, 401, fiber.Map{"error": "unauthenticated"})
	}
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return JSON(c, 403, fiber.Map{"error": "two-factor step-up required before managing passkeys"})
	}
	wu, _, err := h.waUser(c, s)
	if err != nil {
		return err
	}
	opts, sd, err := a.WebAuthn.BeginRegistration(wu)
	if err != nil {
		return JSON(c, 400, fiber.Map{"error": err.Error()})
	}
	b, _ := sonic.Marshal(sd)
	if err := a.Store.Redis.PutKV(c.Context(), "wa:reg:"+s.UserID, b, authn.WebAuthnChallengeTTL); err != nil {
		return err
	}
	return JSON(c, 200, opts)
}

func (h *Portal) WebAuthnRegisterFinish(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return JSON(c, 401, fiber.Map{"error": "unauthenticated"})
	}
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return JSON(c, 403, fiber.Map{"error": "two-factor step-up required before managing passkeys"})
	}
	raw, err := a.Store.Redis.TakeKV(c.Context(), "wa:reg:"+s.UserID)
	if err != nil || raw == nil {
		return JSON(c, 400, fiber.Map{"error": "challenge has expired"})
	}
	var sd webauthnSession
	if err := sonic.Unmarshal(raw, &sd); err != nil {
		return err
	}
	wu, u, err := h.waUser(c, s)
	if err != nil {
		return err
	}
	cred, err := a.WebAuthn.FinishRegistration(wu, sd.SessionData, c.Body())
	if err != nil {
		return JSON(c, 400, fiber.Map{"error": "Registration verification failed"})
	}
	label := c.Query("label")
	if label == "" {
		label = "Passkey"
	}
	if err := a.IAM.AddWebAuthnCredential(c.Context(), u.ID, label, authn.FromWebAuthn(cred)); err != nil {
		return JSON(c, 400, fiber.Map{"error": "Failed to save credential"})
	}
	h.audit(c, "passkey_registered", s, s.Username, 200)
	return JSON(c, 200, fiber.Map{"redirect": "/portal/security?ok=" + queryEscape("Passkey bound successfully")})
}

// ---------- Password recovery ----------

func (h *Portal) ResetPage(c fiber.Ctx) error {
	return Render(c, 200, portal.Reset(page(h.App, c, "Reset password", ""), c.Query("sent") == "1"))
}

func (h *Portal) Reset(c fiber.Ctx) error {
	a := h.App
	login := strings.TrimSpace(c.FormValue("login"))
	if locked, _ := a.Reg.IsLocked(c.Context(), h.ip(c), "reset:"+login); locked {
		return c.Redirect().To("/portal/reset?sent=1")
	}
	_, _ = a.Reg.Fail(c.Context(), h.ip(c), "reset:"+login)
	if u, err := a.IAM.FindUser(c.Context(), login); err == nil && u != nil && u.Status == entuser.StatusActive {
		tok, _ := authn.RandomSecret(32)
		_ = a.Store.Redis.PutKV(c.Context(), "pwreset:"+authn.HashTokenSHA256(tok), []byte(u.ID.String()), 30*time.Minute)
		link := strings.TrimRight(a.Cfg.Server.ExternalURL, "/") + "/portal/reset/confirm?token=" + tok
		_ = a.Notify.Notify(c.Context(), notify.Event{Type: "password_reset", Severity: "info", Title: "Password reset request", Fields: map[string]any{"username": u.Username, "reset_link": link}})
	}
	return c.Redirect().To("/portal/reset?sent=1")
}

func (h *Portal) ResetConfirmPage(c fiber.Ctx) error {
	return Render(c, 200, portal.ResetConfirm(page(h.App, c, "Set new password", ""), c.Query("token")))
}

func (h *Portal) ResetConfirm(c fiber.Ctx) error {
	a := h.App
	pw := c.FormValue("password")
	if len(pw) < 12 {
		return c.Redirect().To("/portal/reset/confirm?token=" + queryEscape(c.FormValue("token")) + "&err=" + queryEscape("Password must be at least 12 characters"))
	}
	raw, err := a.Store.Redis.TakeKV(c.Context(), "pwreset:"+authn.HashTokenSHA256(c.FormValue("token")))
	if err != nil || raw == nil {
		return c.Redirect().To("/portal/reset?err=" + queryEscape("The reset link is invalid or has expired"))
	}
	uid := mustUUID(string(raw))
	hash, err := authn.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := a.Store.Ent.User.UpdateOneID(uid).SetPasswordHash(hash).SetMustChangePassword(false).Exec(c.Context()); err != nil {
		return err
	}
	_, _ = a.RevokeAllSessions(c.Context(), uid.String(), "password_reset")
	return c.Redirect().To("/portal/login?ok=" + queryEscape("Password has been reset; please log in again"))
}

// ---------- Personal security center ----------

func (h *Portal) Security(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if s == nil {
		return c.Redirect().To("/portal/login")
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	d := viewmodel.SecurityData{Page: page(a, c, "Security Center", ""), MFAEnabled: u.MfaEnabled, TOTPEnabled: u.MfaEnabled && len(u.TotpSecretEncrypted) > 0}
	if rc, ok := c.Locals("recovery_codes").([]string); ok {
		d.RecoveryCodes = rc
	}
	if pending, _ := a.Store.Redis.Client.Get(c.Context(), a.Store.Redis.Prefix+"kv:totp:pending:"+s.UserID).Result(); pending != "" && !d.TOTPEnabled {
		d.TOTPSecret = pending
		d.TOTPURI = authn.TOTPURI("authz", u.Username, pending)
		if qr, err := authn.TOTPQRDataURL(d.TOTPURI); err == nil {
			d.TOTPQR = qr
		}
	}
	rows, _ := a.IAM.WebAuthnCredentials(c.Context(), u.ID)
	for _, r := range rows {
		d.Passkeys = append(d.Passkeys, viewmodel.PasskeyItem{ID: r.ID.String(), Label: r.Label, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, Clone: r.CloneWarning})
	}
	sessions, _ := a.Sessions.ListByUser(c.Context(), s.UserID)
	for id, ss := range sessions {
		d.Sessions = append(d.Sessions, viewmodel.SessionItem{ID: id, Current: id == h.sid(c), IP: ss.ClientIP, UserAgent: ss.UserAgent, Level: ss.AuthenticationLevel.String(), LastSeen: ss.LastActivityAt, CreatedAt: ss.CreatedAt})
	}
	return Render(c, 200, portal.Security(d))
}

func (h *Portal) ChangePassword(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	ok, _ := authn.VerifyPassword(c.FormValue("current"), u.PasswordHash)
	pw := c.FormValue("password")
	if !ok || len(pw) < 12 {
		return c.Redirect().To("/portal/security?err=" + queryEscape("Current password is incorrect or the new password is shorter than 12 characters"))
	}
	hash, _ := authn.HashPassword(pw)
	if err := a.Store.Ent.User.UpdateOneID(u.ID).SetPasswordHash(hash).SetMustChangePassword(false).Exec(c.Context()); err != nil {
		return err
	}
	// Sign out other sessions so a stolen session cannot survive a password change.
	if all, err := a.Sessions.ListByUser(c.Context(), s.UserID); err == nil {
		for id := range all {
			if id != h.sid(c) {
				_ = a.Sessions.DestroyByID(c.Context(), s.UserID, id)
			}
		}
	}
	h.audit(c, "password_changed", s, s.Username, 200)
	return c.Redirect().To("/portal/security?ok=" + queryEscape("Password changed"))
}

// needsStepUpForFactors reports whether managing second factors requires step-up first:
// the account already has a second factor, but this session has only completed 1FA.
// Without this check, a password-only session could remove or replace the user's 2FA.
func (h *Portal) needsStepUpForFactors(c fiber.Ctx, s *session.SessionState) (bool, error) {
	if s.AuthenticationLevel >= session.LevelTwoFactor {
		return false, nil
	}
	u, err := h.App.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return false, err
	}
	if u.MfaEnabled {
		return true, nil
	}
	n, err := h.App.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.UserIDEQ(u.ID)).Count(c.Context())
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (h *Portal) TOTPBegin(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return c.Redirect().To("/portal/2fa?rd=" + queryEscape("/portal/security"))
	}
	secret, err := authn.GenerateTOTPSecret()
	if err != nil {
		return err
	}
	_ = a.Store.Redis.PutKV(c.Context(), "totp:pending:"+s.UserID, []byte(secret), 10*time.Minute)
	return c.Redirect().To("/portal/security")
}

func (h *Portal) TOTPConfirm(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return c.Redirect().To("/portal/2fa?rd=" + queryEscape("/portal/security"))
	}
	pending, _ := a.Store.Redis.Client.Get(c.Context(), a.Store.Redis.Prefix+"kv:totp:pending:"+s.UserID).Result()
	if pending == "" {
		return c.Redirect().To("/portal/security?err=" + queryEscape("Binding session has expired"))
	}
	ok, _ := authn.ValidateTOTP(c.Context(), a.Store.Redis, s.UserID, pending, c.FormValue("code"), time.Now())
	if !ok {
		return c.Redirect().To("/portal/security?err=" + queryEscape("Incorrect code"))
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	if err := a.IAM.SetTOTPSecret(c.Context(), u, pending); err != nil {
		return err
	}
	plain, hashes, err := authn.GenerateRecoveryCodes(8)
	if err != nil {
		return err
	}
	if err := a.Store.Ent.User.UpdateOneID(u.ID).SetMfaEnabled(true).SetRecoveryCodesHash(hashes).Exec(c.Context()); err != nil {
		return err
	}
	_, _ = a.Store.Redis.TakeKV(c.Context(), "totp:pending:"+s.UserID)
	h.audit(c, "totp_enabled", s, s.Username, 200)
	c.Locals("recovery_codes", plain)
	return h.Security(c)
}

func (h *Portal) TOTPDisable(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return c.Redirect().To("/portal/2fa?rd=" + queryEscape("/portal/security"))
	}
	u, err := a.IAM.GetUser(c.Context(), mustUUID(s.UserID))
	if err != nil {
		return err
	}
	if err := a.Store.Ent.User.UpdateOneID(u.ID).SetMfaEnabled(false).ClearTotpSecretEncrypted().SetRecoveryCodesHash([]string{}).Exec(c.Context()); err != nil {
		return err
	}
	h.audit(c, "totp_disabled", s, s.Username, 200)
	return c.Redirect().To("/portal/security?ok=" + queryEscape("TOTP disabled"))
}

func (h *Portal) PasskeyDelete(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	if need, err := h.needsStepUpForFactors(c, s); err != nil {
		return err
	} else if need {
		return c.Redirect().To("/portal/2fa?rd=" + queryEscape("/portal/security"))
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Redirect().To("/portal/security")
	}
	_, _ = a.Store.Ent.WebauthnCredential.Delete().Where(webauthncredential.IDEQ(id), webauthncredential.UserIDEQ(mustUUID(s.UserID))).Exec(c.Context())
	return c.Redirect().To("/portal/security?ok=" + queryEscape("Passkey deleted"))
}

func (h *Portal) SessionRevoke(c fiber.Ctx) error {
	s := h.state(c)
	_ = h.App.Sessions.DestroyByID(c.Context(), s.UserID, c.Params("id"))
	return c.Redirect().To("/portal/security")
}

func (h *Portal) SessionsRevokeAll(c fiber.Ctx) error {
	a := h.App
	s := h.state(c)
	all, _ := a.Sessions.ListByUser(c.Context(), s.UserID)
	for id := range all {
		if id != h.sid(c) {
			_ = a.Sessions.DestroyByID(c.Context(), s.UserID, id)
		}
	}
	return c.Redirect().To("/portal/security?ok=" + queryEscape("Other sessions logged out"))
}
