package datachannel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDialWebsocketRejectsRedirects(t *testing.T) {
	var followed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
			return
		}
		followed.Store(true)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	for _, hc := range []*http.Client{nil, client} {
		_, err := DialWebsocket(t.Context(), WebsocketConfig{
			URL:        "ws" + strings.TrimPrefix(server.URL, "http"),
			HTTPClient: hc,
		})
		var permanent permanentError
		if !errors.As(err, &permanent) {
			t.Errorf("expected permanent upgrade failure, got %v", err)
		}
		if followed.Load() {
			t.Fatal("followed websocket redirect")
		}
	}
	if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != nil {
		t.Error("changed caller's redirect policy")
	}
}
