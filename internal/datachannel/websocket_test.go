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

func TestDialWebsocketRequestTimeoutIsRetryable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusRequestTimeout)
	}))
	defer server.Close()
	_, err := DialWebsocket(t.Context(), WebsocketConfig{
		URL: "ws" + strings.TrimPrefix(server.URL, "http"),
	})
	if err == nil {
		t.Fatal("expected upgrade failure")
	}
	var permanent permanentError
	if errors.As(err, &permanent) {
		t.Errorf("408 Request Timeout was treated as permanent: %v", err)
	}
}

func TestIsLoopbackCaseInsensitive(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "::1"} {
		if !isLoopback(host) {
			t.Errorf("isLoopback(%q) = false", host)
		}
	}
}

func TestDialWebsocketRejectsInvalidStreamURLs(t *testing.T) {
	urls := []string{
		"wss://user:pass@ssmmessages.us-east-1.amazonaws.com/v1/data-channel/id",
		"ws://user@localhost:8080/v1/data-channel/id",
		"wss:///v1/data-channel/id",
		"ws:///v1/data-channel/id",
		"http://localhost:8080/v1/data-channel/id",
		"ws://example.com/v1/data-channel/id",
	}
	for _, raw := range urls {
		_, err := DialWebsocket(t.Context(), WebsocketConfig{URL: raw})
		var permanent permanentError
		if !errors.As(err, &permanent) {
			t.Errorf("DialWebsocket(%q) = %v, want permanent error", raw, err)
		}
	}
}
