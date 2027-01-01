package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var errTransactionNotFound = errors.New("recovery: transaction not found")

// The prior UUID-only values cannot prove which email the caller selected.
const recoveryTransactionKeyPrefix = "recovery:transaction:v2:"

// RedisTransactionStore implements single-use recovery transactions with
// Redis GETDEL. The key contains only SHA-256(transaction_id).
type RedisTransactionStore struct {
	client *redis.Client
}

// NewRedisTransactionStore constructs a single-use transaction store backed by
// Redis.
func NewRedisTransactionStore(client *redis.Client) (*RedisTransactionStore, error) {
	if client == nil {
		return nil, errors.New("recovery: redis client is required")
	}
	return &RedisTransactionStore{client: client}, nil
}

// Save rounds down to Redis precision. A delayed or retried SET cannot renew the fence.
func (s *RedisTransactionStore) Save(ctx context.Context, tokenHash string, subject TransactionSubject, expiresAt time.Time) error {
	if expiresAt.UnixMilli() <= time.Now().UnixMilli() {
		return errTransactionNotFound
	}
	err := s.client.Do(ctx, "SET", recoveryTransactionKeyPrefix+tokenHash, subject.UserID.String()+":"+subject.EmailBinding, "NX", "PXAT", expiresAt.UnixMilli()).Err()
	if errors.Is(err, redis.Nil) {
		return errors.New("recovery: transaction hash collision")
	}
	return err
}

// Take atomically consumes a recovery transaction and returns its subject.
func (s *RedisTransactionStore) Take(ctx context.Context, tokenHash string) (TransactionSubject, error) {
	raw, err := s.client.GetDel(ctx, recoveryTransactionKeyPrefix+tokenHash).Result()
	if errors.Is(err, redis.Nil) {
		return TransactionSubject{}, errTransactionNotFound
	}
	if err != nil {
		return TransactionSubject{}, err
	}
	idText, binding, found := strings.Cut(raw, ":")
	id, err := uuid.Parse(idText)
	if err != nil || !found || id == uuid.Nil {
		return TransactionSubject{}, errors.New("recovery: corrupt transaction subject")
	}
	if binding != "" {
		digest, err := hex.DecodeString(binding)
		if err != nil || len(digest) != sha256.Size {
			return TransactionSubject{}, errors.New("recovery: corrupt transaction email binding")
		}
	}
	return TransactionSubject{UserID: id, EmailBinding: binding}, nil
}

type memoryTransaction struct {
	subject   TransactionSubject
	expiresAt time.Time
}

// MemoryTransactionStore is development/test-only and preserves the same
// atomic consume semantics under a mutex.
type MemoryTransactionStore struct {
	mu    sync.Mutex
	items map[string]memoryTransaction
	now   func() time.Time
}

// NewMemoryTransactionStore constructs a development/test transaction store.
func NewMemoryTransactionStore() *MemoryTransactionStore {
	return &MemoryTransactionStore{items: make(map[string]memoryTransaction), now: time.Now}
}

// Save preserves the original deadline even after delayed delivery.
func (s *MemoryTransactionStore) Save(_ context.Context, tokenHash string, subject TransactionSubject, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.now().Before(expiresAt) {
		return errTransactionNotFound
	}
	if _, exists := s.items[tokenHash]; exists {
		return errors.New("recovery: transaction hash collision")
	}
	s.items[tokenHash] = memoryTransaction{subject: subject, expiresAt: expiresAt}
	return nil
}

// Take atomically consumes a recovery transaction and returns its subject.
func (s *MemoryTransactionStore) Take(_ context.Context, tokenHash string) (TransactionSubject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.items[tokenHash]
	if !ok {
		return TransactionSubject{}, errTransactionNotFound
	}
	delete(s.items, tokenHash)
	if !s.now().Before(entry.expiresAt) {
		return TransactionSubject{}, errTransactionNotFound
	}
	return entry.subject, nil
}
