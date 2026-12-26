package identity

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fastabc/fastiam/iam"
)

func TestRateLimitResponseDoesNotInviteEarlyRetry(t *testing.T) {
	for _, tc := range []struct {
		wait    time.Duration
		seconds string
	}{
		{0, "1"},
		{time.Second, "1"},
		{1500 * time.Millisecond, "2"},
		{math.MaxInt64, "9223372037"},
	} {
		rec := httptest.NewRecorder()
		writeIAMError(rec, iam.RateLimitError{Retry: tc.wait})
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != tc.seconds {
			t.Errorf("delay %s: status=%d Retry-After=%q, want 429 %q", tc.wait, rec.Code, rec.Header().Get("Retry-After"), tc.seconds)
		}
	}
}
