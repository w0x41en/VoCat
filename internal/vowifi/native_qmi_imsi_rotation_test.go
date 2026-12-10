package vowifi

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type rotatingQMIController struct {
	NativeQMIController
	mu    sync.Mutex
	iccid string
	imsis []string
	reads int
}

func (controller *rotatingQMIController) ReadNativeQMIIdentity(context.Context, string) (string, string, string, string, string, error) {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	imsi := controller.imsis[min(controller.reads, len(controller.imsis)-1)]
	controller.reads++
	return controller.iccid, imsi, "", "", "", nil
}

func TestNativeQMIVerifyWaitsOutMultiIMSIRotation(t *testing.T) {
	previous := nativeQMIIMSIRotationPoll
	nativeQMIIMSIRotationPoll = time.Millisecond
	defer func() { nativeQMIIMSIRotationPoll = previous }()
	binding := nativeQMIBinding{deviceID: "stick", iccid: "8963000000000000001", imsi: "515660000000001"}

	controller := &rotatingQMIController{iccid: binding.iccid, imsis: []string{"204040000000001", "204040000000001", binding.imsi}}
	adapter := &NativeQMIAdapter{controller: controller}
	if err := adapter.verify(context.Background(), binding); err != nil || controller.reads != 3 {
		t.Fatalf("verify = %v after %d reads", err, controller.reads)
	}

	controller = &rotatingQMIController{iccid: "8963000000000000002", imsis: []string{binding.imsi}}
	adapter = &NativeQMIAdapter{controller: controller}
	if err := adapter.verify(context.Background(), binding); !errors.Is(err, ErrEC20IdentityChanged) {
		t.Fatalf("changed ICCID verify = %v", err)
	}

	controller = &rotatingQMIController{iccid: binding.iccid, imsis: []string{"204040000000001"}}
	adapter = &NativeQMIAdapter{controller: controller}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := adapter.verify(ctx, binding); !errors.Is(err, ErrEC20IdentityChanged) {
		t.Fatalf("stuck rotation verify = %v", err)
	}
}
