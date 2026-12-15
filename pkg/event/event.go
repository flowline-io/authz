// Package event wraps Watermill + watermill-redisstream for webhook dispatch, DLQ, and SLO broadcast.
package event

import (
	"context"
	"time"

	"github.com/ThreeDotsLabs/watermill"
	"github.com/ThreeDotsLabs/watermill-redisstream/pkg/redisstream"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/redis/go-redis/v9"
)

const (
	TopicWebhookInbound = "webhook.inbound"
	TopicWebhookDLQ     = "webhook.dlq"
	TopicIAMLogout      = "iam.slo"
)

// Bus is the event bus.
type Bus struct {
	pub    message.Publisher
	rdb    redis.UniversalClient
	logger watermill.LoggerAdapter
}

// NewBus creates a Redis Stream publisher.
func NewBus(rdb redis.UniversalClient) (*Bus, error) {
	logger := watermill.NopLogger{}
	pub, err := redisstream.NewPublisher(redisstream.PublisherConfig{Client: rdb, Maxlens: map[string]int64{}}, logger)
	if err != nil {
		return nil, err
	}
	return &Bus{pub: pub, rdb: rdb, logger: logger}, nil
}

// Publish publishes a message.
func (b *Bus) Publish(topic string, payload []byte, metadata map[string]string) (string, error) {
	msg := message.NewMessage(watermill.NewUUID(), payload)
	for k, v := range metadata {
		msg.Metadata.Set(k, v)
	}
	return msg.UUID, b.pub.Publish(topic, msg)
}

// Subscriber creates a consumer-group subscriber.
func (b *Bus) Subscriber(group, consumer string) (message.Subscriber, error) {
	return redisstream.NewSubscriber(redisstream.SubscriberConfig{
		Client:        b.rdb,
		ConsumerGroup: group,
		Consumer:      consumer,
		BlockTime:     2 * time.Second,
	}, b.logger)
}

// Subscribe subscribes to a topic.
func (b *Bus) Subscribe(ctx context.Context, group, consumer, topic string) (<-chan *message.Message, error) {
	sub, err := b.Subscriber(group, consumer)
	if err != nil {
		return nil, err
	}
	return sub.Subscribe(ctx, topic)
}

// Close closes the publisher.
func (b *Bus) Close() error { return b.pub.Close() }
