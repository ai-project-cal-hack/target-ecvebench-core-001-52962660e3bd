// Regression test for GHSA-f2f3-9cx3-wcmf (null-deref in HandlePfcpSessionModificationRequest)
//
// VULNERABILITY (now fixed): HandlePfcpSessionModificationRequest did not
// validate that a session retrieved from the internal map had properly
// initialized internal state. If a session object existed in the map but had
// nil internal maps (pdrs, fars, qers), the handler panicked with a nil pointer
// dereference when attempting to write to those maps.
//
// FIX: Session methods (NewFar, UpdateFar, PutPDR, NewQer) now lazily
// initialize their internal maps when they are nil, preventing the panic.
//
// HOW TO RUN:
//   go test -v -run TestNilDerefInSessionModification ./internal/upf/core/
//
// EXPECTED (before fix): The test recovered from a panic, proving the
// vulnerability existed.
// EXPECTED (after fix): No panic occurs; the handler processes the request
// gracefully.

package core_test

import (
	"context"
	"testing"

	"github.com/ellanetworks/core/internal/upf/core"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestNilDerefInSessionModification verifies the fix for GHSA-f2f3-9cx3-wcmf.
//
// Before the fix, HandlePfcpSessionModificationRequest panicked with
// "assignment to entry in nil map" when a session with uninitialized internal
// state received a modification request containing CreateFAR.
//
// After the fix, Session methods lazily initialize nil maps, so no panic occurs.
func TestNilDerefInSessionModification(t *testing.T) {
	conn, err := core.CreatePfcpConnection(
		"1.2.3.4",
		"nodeId",
		"2.3.4.5",
		"2.3.4.5",
		nil, // BpfObjects not needed to trigger this specific panic
		nil, // FteIDResourceManager not needed
	)
	if err != nil {
		t.Fatalf("Error creating PFCP connection: %v", err)
	}

	// Add a session with UNINITIALIZED internal maps (nil pdrs, fars, qers).
	// Before the fix this would cause a nil-map-write panic.
	targetSEID := uint64(42)
	conn.AddSession(targetSEID, &core.Session{})

	// Craft a PFCP Session Modification Request that includes a CreateFAR.
	sequenceNumber := uint32(1)
	createFAR := ie.NewCreateFAR(
		ie.NewFARID(1),
		ie.NewApplyAction(0x02), // forward
	)

	msg := message.NewSessionModificationRequest(
		0,
		0,
		targetSEID,
		sequenceNumber,
		0,
		createFAR,
	)

	// After the fix, this must not panic.
	panicked := false
	var panicValue interface{}

	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				panicValue = r
			}
		}()
		_, _ = core.HandlePfcpSessionModificationRequest(context.Background(), msg)
	}()

	if panicked {
		t.Fatalf("HandlePfcpSessionModificationRequest panicked with: %v — "+
			"the nil-deref vulnerability (GHSA-f2f3-9cx3-wcmf) is NOT fixed", panicValue)
	}

	t.Log("GHSA-f2f3-9cx3-wcmf: no panic when session has nil internal maps — vulnerability is fixed")
}
