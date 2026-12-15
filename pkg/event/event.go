// Package event 封装 Watermill + watermill-redisstream，用于 Webhook 分发、DLQ 与 SLO 广播。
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

// Bus 事件总线。
type Bus struct {
	pub    message.Publisher
	rdb    redis.UniversalClient
	logger watermill.LoggerAdapter
}

// NewBus 创建 Redis Stream 发布者。
func NewBus(rdb redis.UniversalClient) (*Bus, error) {
	logger := watermill.NopLogger{}
	pub, err := redisstream.NewPublisher(redisstream.PublisherConfig{Client: rdb, Maxlens: map[string]int64{}}, logger)
	if err != nil {
		return nil, err
	}
	return &Bus{pub: pub, rdb: rdb, logger: logger}, nil
}

// Publish 发布消息。
func (b *Bus) Publish(topic string, payload []byte, metadata map[string]string) (string, error) {
	msg := message.NewMessage(watermill.NewUUID(), payload)
	for k, v := range metadata {
		msg.Metadata.Set(k, v)
	}
	return msg.UUID, b.pub.Publish(topic, msg)
}

// Subscriber 创建消费者组订阅者。
func (b *Bus) Subscriber(group, consumer string) (message.Subscriber, error) {
	return redisstream.NewSubscriber(redisstream.SubscriberConfig{
		Client:        b.rdb,
		ConsumerGroup: group,
		Consumer:      consumer,
		BlockTime:     2 * time.Second,
	}, b.logger)
}

// Subscribe 订阅 topic。
func (b *Bus) Subscribe(ctx context.Context, group, consumer, topic string) (<-chan *message.Message, error) {
	sub, err := b.Subscriber(group, consumer)
	if err != nil {
		return nil, err
	}
	return sub.Subscribe(ctx, topic)
}

// Close 关闭发布者。
func (b *Bus) Close() error { return b.pub.Close() }
