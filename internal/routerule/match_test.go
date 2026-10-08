package routerule

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMuxerMatch(t *testing.T) {
	muxer, err := NewMuxer()
	require.NoError(t, err)

	handler := func(code int) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(code)
		})
	}
	// Added out of priority order: indexes follow descending priority
	require.NoError(t, muxer.AddRoute("PathPrefix(`/a`)", 10, handler(201)))
	require.NoError(t, muxer.AddRoute("PathPrefix(`/a/b`)", 20, handler(202)))
	require.NoError(t, muxer.AddRoute("Host(`example.org`)", 5, handler(203)))
	muxer.SetDefaultHandler(handler(http.StatusNotFound))

	tests := []struct {
		target    string
		wantIndex int
		wantOK    bool
		wantCode  int
	}{
		{"http://example.com/a/b/c", 0, true, 202},
		{"http://example.com/a/x", 1, true, 201},
		{"http://example.org/z", 2, true, 203},
		{"http://example.com/z", -1, false, http.StatusNotFound},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, tt.target, nil)

		// Stable across calls
		for range 2 {
			index, ok := muxer.Match(req)
			assert.Equal(t, tt.wantIndex, index, "index for %s", tt.target)
			assert.Equal(t, tt.wantOK, ok, "ok for %s", tt.target)
		}
		assert.Nil(t, getRoutingPath(req), "Match should not modify the request for %s", tt.target)

		// The index is that of the route ServeHTTP serves
		rec := httptest.NewRecorder()
		muxer.ServeHTTP(rec, req)
		assert.Equal(t, tt.wantCode, rec.Code, "ServeHTTP for %s", tt.target)
		if tt.wantOK {
			rec = httptest.NewRecorder()
			muxer.routes[tt.wantIndex].handler.ServeHTTP(rec, req)
			assert.Equal(t, tt.wantCode, rec.Code, "route at index %d for %s", tt.wantIndex, tt.target)
		}
	}

	// A request that cannot be prepared for routing matches no route
	req := httptest.NewRequest(http.MethodGet, "http://example.com/a", nil)
	req.URL = nil
	index, ok := muxer.Match(req)
	assert.Equal(t, -1, index)
	assert.False(t, ok)
}
