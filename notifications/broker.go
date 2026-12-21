package notifications

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/abeta-dev/go-libs/workerpool"
)

// Sentinel errors returned by the notification broker.
var (
	ErrNoSenderRegistered = errors.New("no sender registered for channel")
	ErrEmptyRecipients    = errors.New("message recipients cannot be empty")
	ErrBrokerClosed       = errors.New("notification broker is closed")
	ErrEmptyFallbackChain = errors.New("fallback channel chain cannot be empty")
)

// Broker coordinates multi-channel message dispatching.
type Broker interface {
	RegisterSender(sender Sender)
	Send(ctx context.Context, msg Message) error
	SendWithFallback(ctx context.Context, msg Message, chain []Channel) (Channel, error)
	SendAsync(ctx context.Context, msg Message) error
	Close()
}

// Config configures the notification broker.
type Config struct {
	Workers   int
	QueueSize int
	Logger    *slog.Logger
}

// DefaultConfig returns default pool dimensions for background notification delivery.
func DefaultConfig() Config {
	return Config{
		Workers:   4,
		QueueSize: 100,
		Logger:    slog.Default(),
	}
}

type defaultBroker struct {
	mu        sync.RWMutex
	senders   map[Channel]Sender
	pool      *workerpool.Pool
	logger    *slog.Logger
	closed    bool
	closeOnce sync.Once
}

// NewBroker creates a new notification broker powered by a bounded worker pool.
func NewBroker(cfg Config) Broker {
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 100
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	p := workerpool.New(cfg.Workers, cfg.QueueSize, workerpool.WithLogger(cfg.Logger))

	return &defaultBroker{
		senders: make(map[Channel]Sender),
		pool:    p,
		logger:  cfg.Logger,
	}
}

// RegisterSender binds a channel sender adapter to the broker.
func (b *defaultBroker) RegisterSender(sender Sender) {
	if sender == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.senders[sender.Channel()] = sender
}

// Send synchronously dispatches the message to all configured channels.
func (b *defaultBroker) Send(ctx context.Context, msg Message) error {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBrokerClosed
	}
	b.mu.RUnlock()

	return b.sendInternal(ctx, msg)
}

func (b *defaultBroker) sendInternal(ctx context.Context, msg Message) error {
	if len(msg.Recipients) == 0 {
		return ErrEmptyRecipients
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}

	channels := msg.Channels
	if len(channels) == 0 {
		// Default to all registered channels
		b.mu.RLock()
		for ch := range b.senders {
			channels = append(channels, ch)
		}
		b.mu.RUnlock()
	}

	var errs []error
	for _, ch := range channels {
		b.mu.RLock()
		sender, ok := b.senders[ch]
		b.mu.RUnlock()

		if !ok {
			errs = append(errs, fmt.Errorf("%w: %s", ErrNoSenderRegistered, ch))
			continue
		}

		if err := sender.Send(ctx, msg); err != nil {
			errs = append(errs, fmt.Errorf("channel %s failed: %w", ch, err))
		}
	}

	return errors.Join(errs...)
}

// SendWithFallback attempts delivery across chain in priority order, returning the first
// channel that succeeds. If chain is empty, msg.Channels is used as the fallback order.
// Returns ErrEmptyFallbackChain when no candidate channels are supplied.
func (b *defaultBroker) SendWithFallback(ctx context.Context, msg Message, chain []Channel) (Channel, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return "", ErrBrokerClosed
	}
	b.mu.RUnlock()

	if len(msg.Recipients) == 0 {
		return "", ErrEmptyRecipients
	}

	candidates := chain
	if len(candidates) == 0 {
		candidates = msg.Channels
	}
	if len(candidates) == 0 {
		return "", ErrEmptyFallbackChain
	}

	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}

	var errs []error
	for _, ch := range candidates {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			return "", errors.Join(errs...)
		}

		b.mu.RLock()
		sender, ok := b.senders[ch]
		b.mu.RUnlock()

		if !ok {
			errs = append(errs, fmt.Errorf("%w: %s", ErrNoSenderRegistered, ch))
			continue
		}

		attempt := msg
		attempt.Channels = []Channel{ch}
		err := sender.Send(ctx, attempt)
		if err == nil {
			return ch, nil
		}
		errs = append(errs, fmt.Errorf("channel %s failed: %w", ch, err))
		if ctx.Err() != nil {
			return "", errors.Join(errs...)
		}
	}

	return "", errors.Join(errs...)
}

func cloneMessage(msg Message) Message {
	cloned := msg
	cloned.Channels = slices.Clone(msg.Channels)
	cloned.Recipients = slices.Clone(msg.Recipients)
	cloned.Metadata = maps.Clone(msg.Metadata)
	if len(msg.Attachments) > 0 {
		cloned.Attachments = make([]Attachment, len(msg.Attachments))
		for i, att := range msg.Attachments {
			att.Data = slices.Clone(att.Data)
			cloned.Attachments[i] = att
		}
	}
	return cloned
}

// SendAsync enqueues the message for non-blocking background dispatching via the worker pool,
// respecting context cancellation and deadlines when submitting to the queue.
func (b *defaultBroker) SendAsync(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBrokerClosed
	}
	b.mu.RUnlock()

	msgCopy := cloneMessage(msg)
	err := b.pool.SubmitContext(ctx, func() {
		// Use a detached background context with timeout for background dispatch
		dispatchCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := b.sendInternal(dispatchCtx, msgCopy); err != nil {
			b.logger.Error("failed to dispatch async notification",
				"id", msgCopy.ID,
				"title", msgCopy.Title,
				"error", err,
			)
		}
	})
	if errors.Is(err, workerpool.ErrPoolClosed) {
		return ErrBrokerClosed
	}
	return err
}

// Close gracefully stops the worker pool and shuts down the broker.
// Concurrent Close callers all wait until queued async messages finish draining.
func (b *defaultBroker) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		b.pool.StopWait()
	})
}
