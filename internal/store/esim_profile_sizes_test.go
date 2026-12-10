package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestESIMProfileSizes(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vocat.db")
	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const eid = "89049032000000000000000000000001"
	if err := database.SaveESIMProfileSize(ctx, ESIMProfileSize{EID: " 89049032000000000000000000000001 ", ICCID: "8944100040012801425", Bytes: 30000}); err != nil {
		t.Fatal(err)
	}
	// A re-download of the same profile replaces the earlier record.
	if err := database.SaveESIMProfileSize(ctx, ESIMProfileSize{EID: eid, ICCID: "8944100040012801425", Bytes: 41984, Measured: true}); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveESIMProfileSize(ctx, ESIMProfileSize{EID: eid, ICCID: "8963000000000000001", Bytes: 0}); err == nil {
		t.Fatal("zero size accepted")
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	// The table survives a reopen without a schema version bump.
	database, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	sizes, err := database.ESIMProfileSizes(ctx)
	if err != nil || len(sizes) != 1 {
		t.Fatalf("sizes = %#v, %v", sizes, err)
	}
	if got := sizes[0]; got.EID != eid || got.Bytes != 41984 || !got.Measured {
		t.Fatalf("sizes[0] = %#v", got)
	}
	if err := database.DeleteESIMProfileSize(ctx, "8944100040012801425"); err != nil {
		t.Fatal(err)
	}
	if sizes, _ := database.ESIMProfileSizes(ctx); len(sizes) != 0 {
		t.Fatalf("deleted size still listed: %#v", sizes)
	}
}
