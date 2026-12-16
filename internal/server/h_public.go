package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"authz/internal/ent"
	"authz/internal/ent/app"
	"authz/internal/ent/connection"
	"authz/internal/ent/webhookevent"
	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/connector"
	"authz/pkg/event"
	"authz/pkg/webhook"
)

type Public struct{ App *App }

func NewPublic(a *App) *Public { return &Public{App: a} }

func requestHeaders(c fiber.Ctx) map[string][]string {
	h := map[string][]string{}
	c.Request().Header.VisitAll(func(k, v []byte) {
		h[string(k)] = append(h[string(k)], string(v))
	})
	return h
}

// Webhook /public/webhooks/:app_id
func (h *Public) Webhook(c fiber.Ctx) error {
	a := h.App
	appID, err := uuid.Parse(c.Params("app_id"))
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "app_not_found"})
	}
	ap, err := a.Store.Ent.App.Query().Where(app.IDEQ(appID)).Only(c.Context())
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "app_not_found"})
	}
	prov, err := a.Store.Ent.Provider.Get(c.Context(), ap.ProviderID)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "provider_not_found"})
	}
	ac, _ := connector.ParseAuthConfig(prov.AuthConfig)
	secrets, err := a.Webhooks.AppSecrets(ap)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{"error": "decrypt_failed"})
	}
	body := append([]byte(nil), c.Body()...)
	if err := webhook.VerifyUpstream(ac.WebhookSignatureStyle, secrets.WebhookSecret, fiber2http(c), body, time.Now()); err != nil {
		return c.Status(401).JSON(fiber.Map{"error": "invalid_signature"})
	}

	// Slack URL verification
	var probe map[string]any
	if sonic.Unmarshal(body, &probe) == nil {
		if t, _ := probe["type"].(string); t == "url_verification" {
			return c.JSON(fiber.Map{"challenge": probe["challenge"]})
		}
	}

	ext := connector.ExtractJSONPath(body, ac.WebhookAccountIDPath)
	eventType := connector.ExtractJSONPath(body, ac.WebhookEventTypePath)
	eventID := webhookEventID(c, ac.WebhookEventIDHeader, appID, body)

	fresh, err := a.Store.Redis.FirstSeen(c.Context(), "webhook:"+appID.String()+":"+eventID, 24*time.Hour)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{"error": "idempotency_error"})
	}
	if !fresh {
		return c.Status(200).JSON(fiber.Map{"status": "duplicate"})
	}

	msg := webhook.InboundMessage{EventID: eventID, AppID: appID.String(), ExternalAccountID: ext, EventType: eventType, Payload: body, ReceivedAt: time.Now().Unix()}
	status := webhookevent.DeliveryStatusReceived
	msg.ConnectionID = h.resolveWebhookConnection(c.Context(), appID, ext)
	if msg.ConnectionID == "" {
		status = webhookevent.DeliveryStatusIgnored
	}
	rec := store.EventRecord{EventID: eventID, AppID: appID, EventType: eventType, ExternalAccountID: ext, Payload: body, Status: status}
	if msg.ConnectionID != "" {
		cid := mustUUID(msg.ConnectionID)
		rec.ConnectionID = &cid
	}
	_, _ = a.Webhooks.RecordEvent(c.Context(), rec)

	if msg.ConnectionID != "" {
		payload, _ := sonic.Marshal(msg)
		if _, err := a.Bus.Publish(event.TopicWebhookInbound, payload, nil); err != nil {
			return c.Status(500).JSON(fiber.Map{"error": "enqueue_failed"})
		}
	}
	return c.Status(200).JSON(fiber.Map{"status": "accepted", "event_id": eventID})
}

func webhookEventID(c fiber.Ctx, header string, appID uuid.UUID, body []byte) string {
	if header != "" {
		if id := c.Get(header); id != "" {
			return id
		}
	}
	if id := c.Get("X-GitHub-Delivery"); id != "" {
		return id
	}
	sum := sha256.Sum256(append([]byte(appID.String()), body...))
	return hex.EncodeToString(sum[:16])
}

func (h *Public) resolveWebhookConnection(ctx context.Context, appID uuid.UUID, ext string) string {
	if ext != "" {
		if conn, err := h.App.Webhooks.ConnectionByExternalAccount(ctx, appID, ext); err == nil {
			return conn.ID.String()
		}
		return ""
	}
	// No account extraction path configured: if the App has exactly one connection, attribute to it directly
	conns, _ := h.App.Store.Ent.Connection.Query().Where(connection.AppIDEQ(appID)).Limit(2).All(ctx)
	if len(conns) == 1 {
		return conns[0].ID.String()
	}
	return ""
}

func fiber2http(c fiber.Ctx) http.Header {
	h := http.Header{}
	c.Request().Header.VisitAll(func(k, v []byte) {
		h.Add(string(k), string(v))
	})
	return h
}

// OAuthCallback /public/oauth/callback/:app_id
func (h *Public) OAuthCallback(c fiber.Ctx) error {
	a := h.App
	appID, err := uuid.Parse(c.Params("app_id"))
	if err != nil {
		return c.Status(404).SendString("app not found")
	}
	if e := c.Query("error"); e != "" {
		return c.Status(400).SendString("authorization failed: " + e)
	}
	code, state := c.Query("code"), c.Query("state")
	raw, err := a.Store.Redis.TakeKV(c.Context(), "oauth:state:"+state)
	if err != nil || raw == nil || code == "" {
		return c.Status(400).SendString("invalid state or code")
	}
	var st oauthStateData
	if err := sonic.Unmarshal(raw, &st); err != nil || st.AppID != appID.String() {
		return c.Status(400).SendString("state mismatch")
	}
	ap, err := a.Store.Ent.App.Get(c.Context(), appID)
	if err != nil {
		return c.Status(404).SendString("app not found")
	}
	prov, err := a.Store.Ent.Provider.Get(c.Context(), ap.ProviderID)
	if err != nil {
		return err
	}
	acfg, _ := connector.ParseAuthConfig(prov.AuthConfig)
	secrets, err := a.Webhooks.AppSecrets(ap)
	if err != nil {
		return err
	}
	oc := &oauth2.Config{
		ClientID: ap.ClientID, ClientSecret: secrets.ClientSecret, Scopes: ap.CustomScopes,
		RedirectURL: strings.TrimRight(a.Cfg.Server.ExternalURL, "/") + "/public/oauth/callback/" + appID.String(),
		Endpoint:    oauth2.Endpoint{AuthURL: acfg.AuthURL, TokenURL: acfg.TokenURL},
	}
	var opts []oauth2.AuthCodeOption
	if st.Verifier != "" {
		opts = append(opts, oauth2.VerifierOption(st.Verifier))
	}
	tok, err := oc.Exchange(c.Context(), code, opts...)
	if err != nil {
		return c.Status(502).SendString("token exchange failed")
	}
	creds := auth.Credentials{AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, TokenType: tok.TokenType, ExpiresAt: tok.Expiry}
	connID, err := uuid.Parse(st.ConnectionID)
	if err != nil {
		// create a new connection
		slug := ap.Slug + "-" + tok.AccessToken[:0] + time.Now().Format("20060102150405")
		row, cerr := a.Store.Ent.Connection.Create().SetSlug(slug).SetProviderID(ap.ProviderID).SetAppID(ap.ID).SetDisplayName(ap.DisplayName).Save(c.Context())
		if cerr != nil {
			return cerr
		}
		connID = row.ID
	}
	if err := a.Tokens.SetCredentials(c.Context(), connID, creds); err != nil {
		return err
	}
	_ = a.Store.Ent.Connection.UpdateOneID(connID).SetStatus(connection.StatusActive).Exec(c.Context())
	_ = a.Store.Redis.DeleteToken(c.Context(), connID.String())
	if st.ReturnTo != "" {
		return c.Redirect().To(a.SafeRedirect(st.ReturnTo, "/admin/connections"))
	}
	return c.SendString("Authorization succeeded. Connection " + connID.String() + " has been saved. You may close this page.")
}

type oauthStateData struct {
	AppID        string `json:"app_id"`
	ConnectionID string `json:"connection_id"`
	Verifier     string `json:"verifier"`
	ReturnTo     string `json:"return_to"`
}

var _ = ent.IsNotFound
