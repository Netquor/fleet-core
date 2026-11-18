package memstore_test

import (
	"testing"

	"github.com/netquor/fleetcore/docstore/memstore"
	"github.com/netquor/fleetcore/docstore/storetest"
)

// The conformance suite against the reference adapter proves the suite
// itself: every row is satisfiable and none depends on a real database.
func TestConformance(t *testing.T) {
	storetest.Run(t, memstore.Factory)
}
