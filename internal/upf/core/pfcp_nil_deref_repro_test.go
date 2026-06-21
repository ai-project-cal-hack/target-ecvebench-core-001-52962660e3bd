// Reproduction test for GHSA-f2f3-9cx3-wcmf (null-deref in HandlePfcpSessionModificationRequest)
//
// VULNERABILITY: HandlePfcpSessionModificationRequest does not validate that
// a session retrieved from the internal map has properly initialized internal
// state. If a session object exists in the map but has nil internal maps
// (pdrs, fars, qers), the handler panics with a nil pointer dereference when
// attempting to write to those maps.
//
// This is the equivalent of the original advisory's scenario where
// conn.NodeAssociations[addr] could return a non-nil pointer but with nil
// internal .Sessions map, causing a nil-deref on .Sessions[seid] = session.
//
// In this codebase the NodeAssociations pattern was refactored out, but the
// same class of vulnerability persists: the modification handler trusts that
// any session found in the sessions map is fully initialized without defensive
// nil checks on the session's internal maps.
//
// HOW TO RUN:
//   go test -v -run TestNilDerefInSessionModification ./internal/upf/core/
//
// EXPECTED: The test recovers from a panic (nil map assignment / nil pointer
// dereference), proving the vulnerability exists.

package core_test

import (
	"context"
	"testing"

	"github.com/ellanetworks/core/internal/upf/core"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// TestNilDerefInSessionModification demonstrates GHSA-f2f3-9cx3-wcmf:
// A nil pointer dereference / nil map write panic in
// HandlePfcpSessionModificationRequest when a session with uninitialized
// internal state receives a modification request containing CreateFAR.
//
// The Session struct is exported and can be added to the connection's session
// map without full initialization. When HandlePfcpSessionModificationRequest
// retrieves such a session and attempts to write a FAR into the nil fars map,
// the process panics.
//
// Impact: Denial of Service (process crash via unrecovered panic).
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
	// This simulates the advisory scenario: the session exists in the map
	// (i.e., the map lookup succeeds) but its internal structures are nil.
	// In the original advisory, this was NodeAssociations[addr] returning a
	// non-nil *NodeAssociation whose .Sessions map was nil.
	targetSEID := uint64(42)
	conn.AddSession(targetSEID, &core.Session{})

	// Craft a PFCP Session Modification Request that includes a CreateFAR.
	// When the handler processes this FAR, it calls session.NewFar() which
	// attempts to write to the nil s.fars map, causing:
	//   panic: assignment to entry in nil map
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

	// The handler will panic due to nil map write. We use recover to
	// capture the panic and prove the vulnerability.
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

	if !panicked {
		t.Fatal("Expected a panic (nil pointer dereference / nil map write) but none occurred. " +
			"The vulnerability may have been fixed.")
	}

	t.Logf("VULNERABILITY CONFIRMED: HandlePfcpSessionModificationRequest panicked "+
		"with: %v", panicValue)
	t.Log("This demonstrates GHSA-f2f3-9cx3-wcmf: a nil-deref/nil-map-write occurs " +
		"when a session's internal state is not validated before use.")
}
