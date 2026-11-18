package memstore_test

import (
	"testing"

	"github.com/micromdm/nanomdm/docstore/memstore"
	"github.com/micromdm/nanomdm/docstore/storetest"
)

// The conformance suite against the reference adapter proves the suite
// itself: every row is satisfiable and none depends on a real database.
func TestConformance(t *testing.T) {
	storetest.Run(t, memstore.Factory)
}
