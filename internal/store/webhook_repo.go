package store

import (
	"context"

	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/app"
	"authz/internal/ent/connection"
	"authz/internal/ent/project"
	"authz/internal/ent/provider"
	"authz/internal/ent/webhookevent"
	"authz/internal/ent/webhooksubscription"
)

type WebhookRepo struct {
	c      *ent.Client
	cipher *Cipher
}

func NewWebhookRepo(c *ent.Client, cipher *Cipher) *WebhookRepo {
	return &WebhookRepo{c: c, cipher: cipher}
}

func (r *WebhookRepo) App(ctx context.Context, id uuid.UUID) (*ent.App, error) {
	return r.c.App.Get(ctx, id)
}

func (r *WebhookRepo) AppSecrets(a *ent.App) (AppSecrets, error) {
	var s AppSecrets
	err := r.cipher.OpenJSON(a.ID.String(), a.EncryptedSecrets, a.DekEncrypted, a.KeyVersion, &s)
	return s, err
}

func (r *WebhookRepo) Provider(ctx context.Context, id string) (*ent.Provider, error) {
	return r.c.Provider.Get(ctx, id)
}

func (r *WebhookRepo) ProviderByID(ctx context.Context, id string) (*ent.Provider, error) {
	return r.c.Provider.Query().Where(provider.IDEQ(id)).Only(ctx)
}

// ConnectionByExternalAccount routes exactly by app_id + external_account_id.
func (r *WebhookRepo) ConnectionByExternalAccount(ctx context.Context, appID uuid.UUID, ext string) (*ent.Connection, error) {
	return r.c.Connection.Query().Where(connection.AppIDEQ(appID), connection.ExternalAccountIDEQ(ext)).First(ctx)
}

type Subscription struct {
	ProjectID  string
	ForwardURL string
	EventTypes []string
}

func (r *WebhookRepo) Subscriptions(ctx context.Context, connID uuid.UUID) ([]Subscription, error) {
	rows, err := r.c.WebhookSubscription.Query().Where(webhooksubscription.ConnectionIDEQ(connID), webhooksubscription.EnabledEQ(true)).All(ctx)
	if err != nil {
		return nil, err
	}
	var out []Subscription
	for _, row := range rows {
		out = append(out, Subscription{ProjectID: row.ProjectID, ForwardURL: row.ForwardURL, EventTypes: row.EventTypes})
	}
	return out, nil
}

// ProjectSigningSecret decrypts the project's internal signing secret.
func (r *WebhookRepo) ProjectSigningSecret(ctx context.Context, projectID string) (string, error) {
	p, err := r.c.Project.Query().Where(project.IDEQ(projectID)).Only(ctx)
	if err != nil {
		return "", err
	}
	b, err := r.cipher.Open(p.ID, p.WebhookSigningSecretEncrypted, p.DekEncrypted, p.KeyVersion)
	return string(b), err
}

type EventRecord struct {
	EventID           string
	AppID             uuid.UUID
	ConnectionID      *uuid.UUID
	ProjectID         string
	EventType         string
	ExternalAccountID string
	Payload           []byte
	ForwardURL        string
	Status            webhookevent.DeliveryStatus
	LastError         string
}

func (r *WebhookRepo) RecordEvent(ctx context.Context, e EventRecord) (*ent.WebhookEvent, error) {
	c := r.c.WebhookEvent.Create().SetEventID(e.EventID).SetAppID(e.AppID).SetEventType(e.EventType).
		SetExternalAccountID(e.ExternalAccountID).SetPayload(e.Payload).SetDeliveryStatus(e.Status).
		SetProjectID(e.ProjectID).SetForwardURL(e.ForwardURL).SetLastError(e.LastError)
	if e.ConnectionID != nil {
		c.SetConnectionID(*e.ConnectionID)
	}
	return c.Save(ctx)
}

func (r *WebhookRepo) UpdateDelivery(ctx context.Context, eventID, projectID, forwardURL string, status webhookevent.DeliveryStatus, attempts int, lastErr string) error {
	u := r.c.WebhookEvent.Update().
		Where(webhookevent.EventIDEQ(eventID), webhookevent.ProjectIDEQ(projectID), webhookevent.ForwardURLEQ(forwardURL)).
		SetDeliveryStatus(status).SetRetryCount(attempts).SetLastError(lastErr)
	if status == webhookevent.DeliveryStatusDelivered {
		u.SetDeliveredAt(nowFn())
	}
	_, err := u.Save(ctx)
	return err
}

func (r *WebhookRepo) Event(ctx context.Context, id uuid.UUID) (*ent.WebhookEvent, error) {
	return r.c.WebhookEvent.Get(ctx, id)
}

var _ = app.FieldID
