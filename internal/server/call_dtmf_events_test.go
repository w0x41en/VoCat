package server

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vocat/internal/store"
	"vocat/internal/vowifi"
	"vocat/internal/vowifi/ims"
)

type dtmfVoWiFi struct {
	fakeVoWiFiController
	fakeCallController
	mu   sync.Mutex
	sent []string
	err  error
}

func (controller *dtmfVoWiFi) SendDTMF(_ context.Context, _, callID, digits string) error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	controller.sent = append(controller.sent, callID+":"+digits)
	return controller.err
}

func (controller *dtmfVoWiFi) Calls(id string) ([]vowifi.Call, error) {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return append([]vowifi.Call(nil), controller.calls...), nil
}

func TestCallDTMFSendsDigitsToActiveCall(t *testing.T) {
	controller := &dtmfVoWiFi{
		fakeVoWiFiController: fakeVoWiFiController{state: vowifi.State{IMSReady: true}},
		fakeCallController:   fakeCallController{calls: []vowifi.Call{{ID: "ringing", State: "ringing"}, {ID: "live", State: "active"}}},
	}
	server := &Server{vowifi: controller, logger: regionTestLogger(), maxRequestBodyBytes: 1 << 16}
	post := func(body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/devices/d/calls/dtmf", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		server.handleCallDTMF(recorder, request, store.Device{ID: "d"})
		return recorder
	}
	if recorder := post(`{"digits":"12#a"}`); recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body)
	}
	if len(controller.sent) != 1 || controller.sent[0] != "live:12#A" {
		t.Fatalf("sent = %q", controller.sent)
	}
	if recorder := post(`{"digits":"12;ATH"}`); recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid digits status = %d", recorder.Code)
	}
	controller.err = ims.ErrDTMFUnsupported
	if recorder := post(`{"call_id":"live","digits":"5"}`); recorder.Code != http.StatusConflict {
		t.Fatalf("unsupported DTMF status = %d", recorder.Code)
	}
}

func TestCallEventsStreamsSnapshotAndChanges(t *testing.T) {
	controller := &dtmfVoWiFi{
		fakeVoWiFiController: fakeVoWiFiController{state: vowifi.State{IMSReady: true}},
		fakeCallController:   fakeCallController{calls: []vowifi.Call{{ID: "c1", State: "ringing"}}},
	}
	server := &Server{vowifi: controller, logger: regionTestLogger()}
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.handleCallEvents(w, r, store.Device{ID: "d"})
	}))
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL, nil)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type = %q", response.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(response.Body)
	next := func() string {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read event: %v", err)
			}
			if strings.HasPrefix(line, "data: ") {
				return line
			}
		}
	}
	if first := next(); !strings.Contains(first, `"state":"ringing"`) || !strings.Contains(first, `"transport":"vowifi"`) {
		t.Fatalf("first event = %s", first)
	}
	controller.mu.Lock()
	controller.calls = []vowifi.Call{{ID: "c1", State: "active"}}
	controller.mu.Unlock()
	if second := next(); !strings.Contains(second, `"state":"active"`) {
		t.Fatalf("change event = %s", second)
	}
}
