package merkle

import (
	"errors"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// ---------------------------------------------------------------------------
// SafeTree construction
// ---------------------------------------------------------------------------

func TestNewSafe(t *testing.T) {
	st, err := NewSafe(20)
	if err != nil {
		t.Fatalf("NewSafe(20): %v", err)
	}
	if st.Depth() != 20 {
		t.Fatalf("depth = %d, want 20", st.Depth())
	}
	if st.Count() != 0 {
		t.Fatalf("count = %d, want 0", st.Count())
	}
	if st.NextIndex() != 0 {
		t.Fatalf("nextIndex = %d, want 0", st.NextIndex())
	}
	if st.Capacity() != 1<<20 {
		t.Fatalf("capacity = %d, want %d", st.Capacity(), 1<<20)
	}
}

func TestNewSafe_InvalidDepth(t *testing.T) {
	_, err := NewSafe(0)
	if !errors.Is(err, ErrDepthOutOfRange) {
		t.Fatalf("expected ErrDepthOutOfRange, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// SafeTree insert and root
// ---------------------------------------------------------------------------

func TestSafeTree_InsertAndRoot(t *testing.T) {
	st, _ := NewSafe(10)
	tree, _ := New(10)

	for i := uint64(0); i < 8; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)

		r1, idx1, err1 := st.Insert(leaf)
		r2, idx2, err2 := tree.Insert(leaf)
		if err1 != nil || err2 != nil {
			t.Fatalf("insert %d: safe=%v, tree=%v", i, err1, err2)
		}
		if idx1 != idx2 {
			t.Fatalf("index mismatch at %d", i)
		}
		if !r1.Equal(&r2) {
			t.Fatalf("root mismatch at %d", i)
		}
	}

	sr := st.Root()
	tr := tree.Root()
	if !sr.Equal(&tr) {
		t.Fatal("final root mismatch")
	}
}

// ---------------------------------------------------------------------------
// SafeTree leaf and path
// ---------------------------------------------------------------------------

func TestSafeTree_LeafAndPath(t *testing.T) {
	st, _ := NewSafe(10)

	var leaf fr.Element
	leaf.SetUint64(42)
	root, _, _ := st.Insert(leaf)

	got, err := st.Leaf(0)
	if err != nil {
		t.Fatalf("Leaf(0): %v", err)
	}
	if !got.Equal(&leaf) {
		t.Fatal("leaf value mismatch")
	}

	proof, err := st.Path(0)
	if err != nil {
		t.Fatalf("Path(0): %v", err)
	}
	if !VerifyProof(proof, root, 10) {
		t.Fatal("proof should verify")
	}
}

func TestSafeTree_Leaf_OutOfRange(t *testing.T) {
	st, _ := NewSafe(10)
	_, err := st.Leaf(0)
	if !errors.Is(err, ErrIndexOutOfRange) {
		t.Fatalf("expected ErrIndexOutOfRange, got %v", err)
	}
}

func TestSafeTree_Path_OutOfRange(t *testing.T) {
	st, _ := NewSafe(10)
	_, err := st.Path(0)
	if !errors.Is(err, ErrIndexOutOfRange) {
		t.Fatalf("expected ErrIndexOutOfRange, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// InsertBatch
// ---------------------------------------------------------------------------

func TestSafeTree_InsertBatch(t *testing.T) {
	st, _ := NewSafe(10)
	tree, _ := New(10)

	leaves := make([]fr.Element, 16)
	for i := range leaves {
		leaves[i].SetUint64(uint64(i + 100))
	}

	root, firstIdx, err := st.InsertBatch(leaves)
	if err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}
	if firstIdx != 0 {
		t.Fatalf("firstIndex = %d, want 0", firstIdx)
	}
	if st.Count() != 16 {
		t.Fatalf("count = %d, want 16", st.Count())
	}

	// Insert same leaves into plain tree for comparison
	for _, leaf := range leaves {
		tree.Insert(leaf)
	}
	tr := tree.Root()
	if !root.Equal(&tr) {
		t.Fatal("batch root should match sequential root")
	}
}

func TestSafeTree_InsertBatch_Empty(t *testing.T) {
	st, _ := NewSafe(10)
	var leaf fr.Element
	leaf.SetUint64(1)
	st.Insert(leaf)

	root, firstIdx, err := st.InsertBatch(nil)
	if err != nil {
		t.Fatalf("InsertBatch(nil): %v", err)
	}
	if firstIdx != 1 {
		t.Fatalf("firstIndex = %d, want 1", firstIdx)
	}
	sr := st.Root()
	if !root.Equal(&sr) {
		t.Fatal("root should be unchanged")
	}
}

func TestSafeTree_InsertBatch_TreeFull(t *testing.T) {
	st, _ := NewSafe(2) // capacity = 4

	leaves := make([]fr.Element, 6) // more than capacity
	for i := range leaves {
		leaves[i].SetUint64(uint64(i + 1))
	}

	_, _, err := st.InsertBatch(leaves)
	if !errors.Is(err, ErrTreeFull) {
		t.Fatalf("expected ErrTreeFull, got %v", err)
	}

	// First 4 should have been inserted
	if st.Count() != 4 {
		t.Fatalf("count = %d, want 4 (partial insert)", st.Count())
	}
}

func TestSafeTree_InsertBatch_SecondBatch(t *testing.T) {
	st, _ := NewSafe(10)

	batch1 := make([]fr.Element, 8)
	for i := range batch1 {
		batch1[i].SetUint64(uint64(i + 1))
	}
	st.InsertBatch(batch1)

	batch2 := make([]fr.Element, 4)
	for i := range batch2 {
		batch2[i].SetUint64(uint64(i + 100))
	}
	_, firstIdx, err := st.InsertBatch(batch2)
	if err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}
	if firstIdx != 8 {
		t.Fatalf("firstIndex = %d, want 8", firstIdx)
	}
	if st.Count() != 12 {
		t.Fatalf("count = %d, want 12", st.Count())
	}
}

// ---------------------------------------------------------------------------
// SafeTree marshal/unmarshal
// ---------------------------------------------------------------------------

func TestSafeTree_MarshalUnmarshal(t *testing.T) {
	st, _ := NewSafe(10)
	for i := uint64(0); i < 8; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		st.Insert(leaf)
	}

	data := st.Marshal()
	restored, err := UnmarshalSafe(data)
	if err != nil {
		t.Fatalf("UnmarshalSafe: %v", err)
	}

	sr := st.Root()
	rr := restored.Root()
	if !sr.Equal(&rr) {
		t.Fatal("root mismatch after unmarshal")
	}
	if st.Count() != restored.Count() {
		t.Fatalf("count mismatch")
	}
}

func TestUnmarshalSafe_InvalidData(t *testing.T) {
	_, err := UnmarshalSafe([]byte{1, 2, 3})
	if !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("expected ErrInvalidSnapshot, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Concurrent writes via SafeTree
// ---------------------------------------------------------------------------

func TestSafeTree_ConcurrentInserts(t *testing.T) {
	st, _ := NewSafe(20) // large enough for many inserts

	const goroutines = 8
	const insertsPerGoroutine = 32
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for g := 0; g < goroutines; g++ {
		go func(offset int) {
			defer wg.Done()
			for i := 0; i < insertsPerGoroutine; i++ {
				var leaf fr.Element
				leaf.SetUint64(uint64(offset*insertsPerGoroutine + i + 1))
				_, _, err := st.Insert(leaf)
				if err != nil {
					t.Errorf("Insert: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	if st.Count() != goroutines*insertsPerGoroutine {
		t.Fatalf("count = %d, want %d", st.Count(), goroutines*insertsPerGoroutine)
	}

	// All proofs should verify
	root := st.Root()
	for i := uint64(0); i < st.Count(); i++ {
		proof, err := st.Path(i)
		if err != nil {
			t.Fatalf("Path(%d): %v", i, err)
		}
		if !VerifyProof(proof, root, 20) {
			t.Fatalf("proof for leaf %d failed", i)
		}
	}
}

func TestSafeTree_ConcurrentReadsAndWrites(t *testing.T) {
	st, _ := NewSafe(20)

	// Pre-insert some leaves
	for i := uint64(0); i < 32; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		st.Insert(leaf)
	}

	var wg sync.WaitGroup

	// Writers
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func(offset int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				var leaf fr.Element
				leaf.SetUint64(uint64(1000 + offset*16 + i))
				st.Insert(leaf)
			}
		}(g)
	}

	// Readers
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				st.Root()
				st.Count()
				st.Leaf(0)
				st.Path(0)
			}
		}()
	}

	wg.Wait()

	expected := uint64(32 + 4*16)
	if st.Count() != expected {
		t.Fatalf("count = %d, want %d", st.Count(), expected)
	}
}
