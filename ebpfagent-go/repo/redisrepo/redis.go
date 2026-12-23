package redisrepo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/model"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/settings"
	"github.com/ebpfagent/ebpfagent-project/ebpfagent-go/solution"
	"github.com/redis/go-redis/v9"
)

// 多实例部署使用
type Redisrepo struct {
	client *redis.Client
}

// redis连接
func New(cfg *settings.RedisConfig) (*Redisrepo, error) {
	client := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Passwd,
		DB:       cfg.DB,
	})
	if err := client.Ping(context.Background()).Err(); err != nil {
		return nil, fmt.Errorf("redis ping: %w", err)
	}
	return &Redisrepo{client: client}, nil
}

var _ solution.AgentMapper = (*Redisrepo)(nil)

// Versioned namespaces prevent collisions with existing unversioned keys.
func keyName(k model.Subject) string {
	if k.BootID != "" {
		return fmt.Sprintf("%sv2:%s:%d:%d", KeyPrefix, base64.RawURLEncoding.EncodeToString([]byte(k.BootID)), k.TGID, k.ProcessStartBoottimeNs)
	}
	return fmt.Sprintf("%sv1:%s:%d", KeyPrefix, base64.RawURLEncoding.EncodeToString([]byte(k.Comm)), k.PID)
}

// 存储、更新状态
func (r *Redisrepo) Isolation(ctx context.Context, k model.Subject, prompt string, state int) error {
	if !k.Valid() {
		return model.ErrIdentity
	}
	key := keyName(k)
	repo := &solution.AgentRepository{
		Prompt:         prompt,
		State:          state,
		LastActiveTime: time.Now(),
	}
	data, err := json.Marshal(repo)
	if err != nil {
		return fmt.Errorf("marshal repo: %w", err)
	}
	return r.client.Set(ctx, key, data, 15*time.Minute).Err()
}

// 获取状态
func (r *Redisrepo) Get(ctx context.Context, k model.Subject) (*solution.AgentRepository, error) {
	if !k.Valid() {
		return nil, model.ErrIdentity
	}
	key := keyName(k)
	data, err := r.client.Get(ctx, key).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("redis get: %w", err)
	}
	var repo solution.AgentRepository
	if err := json.Unmarshal(data, &repo); err != nil {
		return nil, fmt.Errorf("unmarshal repo: %w", err)
	}
	return &repo, nil
}

// 删除
func (r *Redisrepo) Delete(ctx context.Context, k model.Subject) error {
	if !k.Valid() {
		return model.ErrIdentity
	}
	key := keyName(k)
	return r.client.Del(ctx, key).Err()
}

// 关闭(不依赖context直接释放资源)
func (r *Redisrepo) Close() error {
	return r.client.Close()
}

// 关闭(实现业务接口（AgentMapper）的适配器)
func (r *Redisrepo) Shutdown(_ context.Context) error {
	return r.client.Close()
}
