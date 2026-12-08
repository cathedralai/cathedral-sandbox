package snpverify

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSnapshotImportShapesAndEdges(t *testing.T) {
	imageID := "sha256:" + strings.Repeat("a", 64)
	archiveSHA := strings.Repeat("b", 64)
	contentSHA, err := snapshotContentSHA256(imageID, archiveSHA)
	if err != nil {
		t.Fatal(err)
	}
	bindA := strings.Repeat("1", 64)
	bindB := strings.Repeat("2", 64)

	mk := func(seq int64, binding, rcSHA string, st map[string]any) Receipt {
		st["binding_sha256"] = binding
		st["sequence"] = json.Number(int64ToStr(seq))
		return Receipt{ReceiptSHA256: rcSHA, Statement: st}
	}

	srcSnapSHA := strings.Repeat("3", 64)
	impSHA := strings.Repeat("4", 64)
	forkSHA := strings.Repeat("5", 64)

	srcSnap := mk(1, bindA, srcSnapSHA, map[string]any{
		"action":                       "snapshot",
		"sandbox_id":                   "sbx_origin",
		"status":                       json.Number("202"),
		"snapshot_id":                  "snap_0123456789ab",
		"snapshot_image_id":            imageID,
		"snapshot_work_archive_sha256": archiveSHA,
		"snapshot_size_bytes":          json.Number("4096"),
		"snapshot_content_sha256":      contentSHA,
	})
	imp := mk(1, bindB, impSHA, map[string]any{
		"action":                       "snapshot_import",
		"sandbox_id":                   nil,
		"status":                       json.Number("200"),
		"snapshot_id":                  "snap_0123456789ab",
		"snapshot_image_id":            imageID,
		"snapshot_work_archive_sha256": archiveSHA,
		"snapshot_size_bytes":          json.Number("4096"),
		"snapshot_content_sha256":      contentSHA,
		"snapshot_source_sandbox_id":   "sbx_origin",
		"source_receipt_sha256":        srcSnapSHA,
		"source_binding_sha256":        bindA,
	})
	fork := mk(2, bindB, forkSHA, map[string]any{
		"action":                     "create",
		"sandbox_id":                 "sbx_fork_b",
		"status":                     json.Number("200"),
		"snapshot_id":                "snap_0123456789ab",
		"snapshot_content_sha256":    contentSHA,
		"snapshot_receipt_sha256":    impSHA,
		"snapshot_source_sandbox_id": "sbx_origin",
	})

	// 1. Valid shape + valid edges on Hotel B alone and combined Hotel A + Hotel B.
	for _, rc := range []Receipt{srcSnap, imp, fork} {
		if err := checkSnapshotShapes(rc.Statement, "test"); err != nil {
			t.Fatalf("unexpected shape error: %v", err)
		}
	}
	if err := checkSnapshotEdges([]Receipt{imp, fork}); err != nil {
		t.Fatalf("hotel B alone failed: %v", err)
	}
	if err := checkSnapshotEdges([]Receipt{srcSnap, imp, fork}); err != nil {
		t.Fatalf("combined hotel A+B failed: %v", err)
	}

	// 2. Non-null sandbox_id on snapshot_import must fail shape check.
	badSandbox := map[string]any{}
	for k, v := range imp.Statement {
		badSandbox[k] = v
	}
	badSandbox["sandbox_id"] = "sbx_wrong"
	if err := checkSnapshotShapes(badSandbox, "bad"); err == nil {
		t.Fatal("expected error for non-null sandbox_id on snapshot_import")
	}

	// 3. Mismatched source_binding_sha256 against present source receipt must fail edge check.
	badImp := imp
	badImp.Statement = map[string]any{}
	for k, v := range imp.Statement {
		badImp.Statement[k] = v
	}
	badImp.Statement["source_binding_sha256"] = strings.Repeat("9", 64)
	if err := checkSnapshotEdges([]Receipt{srcSnap, badImp, fork}); err == nil {
		t.Fatal("expected edge error for wrong source_binding_sha256")
	}

	// 4. Fork after snapshot_delete on Hotel B must fail edge check.
	del := mk(2, bindB, strings.Repeat("6", 64), map[string]any{
		"action":      "snapshot_delete",
		"sandbox_id":  nil,
		"status":      json.Number("200"),
		"snapshot_id": "snap_0123456789ab",
	})
	lateFork := fork
	lateFork.Statement = map[string]any{}
	for k, v := range fork.Statement {
		lateFork.Statement[k] = v
	}
	lateFork.Statement["sequence"] = json.Number("3")
	if err := checkSnapshotEdges([]Receipt{imp, del, lateFork}); err == nil {
		t.Fatal("expected edge error for fork after snapshot_delete")
	}
}

func int64ToStr(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
