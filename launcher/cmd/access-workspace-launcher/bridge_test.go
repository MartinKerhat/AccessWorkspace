package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBridgeAnswersOnlyUnderItsLoopbackName(t *testing.T) {
	reached := 0
	handler := loopbackHostOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	}))

	for host, wantStatus := range map[string]int{
		"127.0.0.1:47654":      http.StatusOK,
		"localhost:47654":      http.StatusOK,
		"[::1]:47654":          http.StatusOK,
		"rebind.example:47654": http.StatusForbidden, // a page's own domain pointed at 127.0.0.1
		"rebind.example":       http.StatusForbidden,
		"":                     http.StatusForbidden,
	} {
		request := httptest.NewRequest(http.MethodPost, "/launch", nil)
		request.Host = host
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != wantStatus {
			t.Errorf("Host %q: status %d, want %d", host, recorder.Code, wantStatus)
		}
	}
	if reached != 3 {
		t.Errorf("the bridge handler ran %d times, want 3", reached)
	}
}
