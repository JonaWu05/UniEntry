package auth

import (
	"sync"
	"time"
)

// rateLimiter 為固定視窗的計數限流器,狀態只存在記憶體,重啟即歸零。
type rateLimiter struct {
	max    int
	window time.Duration
	now    func() time.Time // 供測試替換時鐘

	mu   sync.Mutex
	hits map[string]*rateWindow
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, now: time.Now, hits: map[string]*rateWindow{}}
}

// allow 為 key 計一次用量。超過上限時回傳 false 與距離視窗重置的時間。
func (l *rateLimiter) allow(key string) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.hits[key]
	if w == nil || !now.Before(w.resetAt) {
		// 機會式清理:key 偏多時掃掉已過期的視窗
		if len(l.hits) > 256 {
			for k, v := range l.hits {
				if !now.Before(v.resetAt) {
					delete(l.hits, k)
				}
			}
		}
		w = &rateWindow{resetAt: now.Add(l.window)}
		l.hits[key] = w
	}
	if w.count >= l.max {
		return false, w.resetAt.Sub(now)
	}
	w.count++
	return true, 0
}
