package server

import (
	"bytes"
	"time"

	"github.com/bytedance/sonic"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	entuser "authz/internal/ent/user"
	"authz/internal/ent/webauthncredential"
	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/session"
	"authz/pkg/notify"
)

const passwordlessCookie = "authz_passkey"

// PasswordlessBegin starts a usernameless Passkey login. No existing session is required.
func (h *Portal) PasswordlessBegin(c fiber.Ctx) error {
	a := h.App
	opts, sd, err := a.WebAuthn.BeginPasswordless()
	if err != nil {
		return JSON(c, 400, fiber.Map{"error": err.Error()})
	}
	id, _ := auth.RandomToken(24)
	b, _ := sonic.Marshal(sd)
	if err := a.Store.Redis.PutKV(c.Context(), "wa:pwless:"+id, b, authn.WebAuthnChallengeTTL); err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: passwordlessCookie, Value: id, Path: "/portal/webauthn", HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode, MaxAge: int(authn.WebAuthnChallengeTTL.Seconds())})
	return JSON(c, 200, opts)
}

// PasswordlessFinish verifies a discoverable Passkey assertion and signs the user in without a password.
// A Passkey with user verification proves possession plus verification, so the session reaches 2FA;
// without user verification the session is only 1FA and step-up still applies.
func (h *Portal) PasswordlessFinish(c fiber.Ctx) error {
	a := h.App
	ip := h.ip(c)
	id := c.Cookies(passwordlessCookie)
	if id == "" {
		return JSON(c, 400, fiber.Map{"error": "challenge has expired"})
	}
	raw, err := a.Store.Redis.TakeKV(c.Context(), "wa:pwless:"+id) // consume once
	c.Cookie(&fiber.Cookie{Name: passwordlessCookie, Value: "", Path: "/portal/webauthn", MaxAge: -1, HTTPOnly: true})
	if err != nil || raw == nil {
		return JSON(c, 400, fiber.Map{"error": "challenge has expired"})
	}
	var sd webauthnSession
	if err := sonic.Unmarshal(raw, &sd); err != nil {
		return err
	}
	if locked, lerr := a.Reg.IsLocked(c.Context(), ip, "passkey"); lerr == nil && locked {
		h.audit(c, "login_locked", nil, "", 429)
		return JSON(c, 429, fiber.Map{"error": "Too many attempts; temporarily locked"})
	}
	var owner *ent.User
	var flagged bool
	handler := h.passwordlessDiscover(c, &owner, &flagged)
	fail := func(username string) error {
		if locked, _ := a.Reg.Fail(c.Context(), ip, "passkey"); locked {
			_ = a.Notify.Notify(c.Context(), notify.Event{Type: "regulation_locked", Severity: "warn", Title: "Too many failed Passkey login attempts; temporarily locked", Fields: map[string]any{"ip": ip}})
		}
		h.audit(c, "login_passkey_failed", nil, username, 401)
		return JSON(c, 401, fiber.Map{"error": "Passkey verification failed"})
	}
	_, cred, err := a.WebAuthn.FinishPasswordless(sd.SessionData, c.Body(), handler)
	if err != nil || owner == nil {
		if cred != nil && cred.Authenticator.CloneWarning {
			name := usernameOrEmpty(owner)
			_ = a.IAM.MarkCloneWarning(c.Context(), cred.ID)
			_ = a.Notify.Notify(c.Context(), notify.Event{Type: "webauthn_clone_warning", Severity: "error", Title: "WebAuthn SignCount regressed; suspected credential clone", Fields: map[string]any{"username": name}})
			h.audit(c, "webauthn_clone_detected", nil, name, 401)
		}
		return fail(usernameOrEmpty(owner))
	}
	if flagged || owner.Status != entuser.StatusActive {
		return fail(owner.Username)
	}
	if locked, lerr := a.Reg.IsLocked(c.Context(), ip, owner.Username); lerr == nil && locked {
		h.audit(c, "login_locked", nil, owner.Username, 429)
		return JSON(c, 429, fiber.Map{"error": "Too many attempts; temporarily locked"})
	}
	_ = a.IAM.UpdateWebAuthnSignCount(c.Context(), cred.ID, authn.FromWebAuthn(cred))
	_ = a.Reg.Success(c.Context(), ip, "passkey")
	return h.issuePasswordlessSession(c, owner, cred)
}

func (h *Portal) passwordlessDiscover(c fiber.Ctx, owner **ent.User, flagged *bool) func(rawID, userHandle []byte) (webauthn.User, error) {
	a := h.App
	return func(rawID, userHandle []byte) (webauthn.User, error) {
		row, err := a.Store.Ent.WebauthnCredential.Query().Where(webauthncredential.CredentialIDEQ(rawID)).Only(c.Context())
		if err != nil {
			return nil, err
		}
		if len(userHandle) > 0 && !bytes.Equal(userHandle, row.UserID[:]) {
			return nil, fiber.ErrUnauthorized
		}
		u, err := a.IAM.GetUser(c.Context(), row.UserID)
		if err != nil {
			return nil, err
		}
		*owner = u
		*flagged = row.CloneWarning
		stored, err := a.IAM.StoredCredentials(c.Context(), u.ID)
		if err != nil {
			return nil, err
		}
		wu := &authn.WebAuthnUser{ID: u.ID, Name: u.Username, DisplayName: u.DisplayName}
		for _, sc := range stored {
			wu.Creds = append(wu.Creds, sc.ToWebAuthn())
		}
		return wu, nil
	}
}

func (h *Portal) issuePasswordlessSession(c fiber.Ctx, owner *ent.User, cred *webauthn.Credential) error {
	a := h.App
	now := time.Now()
	st := &session.SessionState{
		UserID: owner.ID.String(), Username: owner.Username, Email: owner.Email, DisplayName: owner.DisplayName,
		UserScope: string(owner.UserScope), Groups: store.GroupSlugs(owner),
		AuthenticationLevel: session.LevelOneFactor, AuthMethods: []string{"hwk"},
		FirstFactorAt: now, ClientIP: h.ip(c), UserAgent: c.Get("User-Agent"),
	}
	if cred.Flags.UserVerified {
		st.AuthenticationLevel = session.LevelTwoFactor
		st.SecondFactorAt = &now
		st.AuthMethods = []string{"hwk", "uv"}
	}
	if old := h.token(c); old != "" {
		_ = a.Sessions.Destroy(c.Context(), old)
	}
	tok, err := a.Sessions.Create(c.Context(), st)
	if err != nil {
		return err
	}
	setCookie(a, c, tok, false)
	h.audit(c, "login_passwordless_passkey", st, owner.Username, 200)
	rd := c.Query("rd")
	target := a.SafeRedirect(rd, h.defaultAfterLogin(st))
	if st.AuthenticationLevel < session.LevelTwoFactor && st.UserScope == "staff" {
		target = withRD("/portal/2fa", rd)
	}
	return JSON(c, 200, fiber.Map{"redirect": target})
}

func usernameOrEmpty(u *ent.User) string {
	if u == nil {
		return ""
	}
	return u.Username
}

var _ = uuid.Nil
