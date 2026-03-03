package merkle

import (
	"bytes"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	poseidon2 "github.com/nixprotocol/poseidon2-go"
)

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

func TestNew(t *testing.T) {
	tree, err := New(20)
	if err != nil {
		t.Fatalf("New(20): %v", err)
	}
	if tree.Depth() != 20 {
		t.Fatalf("depth = %d, want 20", tree.Depth())
	}
	if tree.Count() != 0 {
		t.Fatalf("count = %d, want 0", tree.Count())
	}
	if tree.NextIndex() != 0 {
		t.Fatalf("nextIndex = %d, want 0", tree.NextIndex())
	}
}

func TestNew_InvalidDepth(t *testing.T) {
	_, err := New(0)
	if err == nil {
		t.Fatal("expected error for depth 0")
	}
	_, err = New(MaxDepth + 1)
	if err == nil {
		t.Fatal("expected error for depth > MaxDepth")
	}
}

func TestNew_BoundaryDepths(t *testing.T) {
	for _, d := range []uint32{1, 2, MaxDepth} {
		tree, err := New(d)
		if err != nil {
			t.Fatalf("New(%d): %v", d, err)
		}
		if tree.Depth() != d {
			t.Fatalf("depth = %d, want %d", tree.Depth(), d)
		}
	}
}

// ---------------------------------------------------------------------------
// Empty tree root
// ---------------------------------------------------------------------------

func TestEmptyTreeRoot(t *testing.T) {
	tree, _ := New(20)
	root := tree.Root()

	// Manually compute: empty root at depth 20
	expected := ZeroHash(20)
	if !root.Equal(&expected) {
		t.Fatalf("empty root mismatch")
	}
}

func TestEmptyTreeRoot_MatchesNixCosmos(t *testing.T) {
	// Verify zero hashes match the Poseidon2 computation
	var z fr.Element // zero
	for i := uint32(1); i <= 5; i++ {
		expected := poseidon2.Hash2(ZeroHash(i-1), ZeroHash(i-1))
		got := ZeroHash(i)
		if !got.Equal(&expected) {
			t.Fatalf("ZeroHash(%d) mismatch", i)
		}
	}
	_ = z
}

// ---------------------------------------------------------------------------
// Insert
// ---------------------------------------------------------------------------

func TestInsert_FirstLeaf(t *testing.T) {
	tree, _ := New(32)

	var leaf fr.Element
	leaf.SetUint64(1)

	root, index, err := tree.Insert(leaf)
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if index != 0 {
		t.Fatalf("index = %d, want 0", index)
	}
	if tree.Count() != 1 {
		t.Fatalf("count = %d, want 1", tree.Count())
	}

	// Root should not be the empty root anymore
	emptyRoot := ZeroHash(32)
	if root.Equal(&emptyRoot) {
		t.Fatal("root should differ from empty root after insert")
	}

	// Root() should match the returned root
	currentRoot := tree.Root()
	if !root.Equal(&currentRoot) {
		t.Fatal("Root() should match Insert return value")
	}
}

func TestInsert_MultipleLeaves(t *testing.T) {
	tree, _ := New(20)

	var roots []fr.Element
	for i := uint64(1); i <= 5; i++ {
		var leaf fr.Element
		leaf.SetUint64(i)
		root, index, err := tree.Insert(leaf)
		if err != nil {
			t.Fatalf("Insert(%d): %v", i, err)
		}
		if index != i-1 {
			t.Fatalf("index = %d, want %d", index, i-1)
		}
		roots = append(roots, root)
	}

	// Each insert should produce a unique root
	for i := 1; i < len(roots); i++ {
		if roots[i].Equal(&roots[i-1]) {
			t.Fatalf("roots %d and %d should differ", i-1, i)
		}
	}
}

func TestInsert_Deterministic(t *testing.T) {
	// Two trees with same inserts should produce same roots
	tree1, _ := New(10)
	tree2, _ := New(10)

	for i := uint64(0); i < 8; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 100)
		root1, _, _ := tree1.Insert(leaf)
		root2, _, _ := tree2.Insert(leaf)
		if !root1.Equal(&root2) {
			t.Fatalf("trees diverged at insert %d", i)
		}
	}
}

func TestInsert_TreeFull(t *testing.T) {
	tree, _ := New(2) // capacity = 4

	for i := uint64(0); i < 4; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		_, _, err := tree.Insert(leaf)
		if err != nil {
			t.Fatalf("Insert(%d): %v", i, err)
		}
	}

	// 5th insert should fail
	var extra fr.Element
	extra.SetUint64(999)
	_, _, err := tree.Insert(extra)
	if err == nil {
		t.Fatal("expected error for full tree")
	}
}

func TestInsert_DepthOne(t *testing.T) {
	tree, _ := New(1) // capacity = 2

	var l0, l1 fr.Element
	l0.SetUint64(10)
	l1.SetUint64(20)

	root0, _, _ := tree.Insert(l0)
	root1, _, _ := tree.Insert(l1)

	// Manual computation:
	// After first insert: root = Hash2(10, zero[0])
	expectedRoot0 := poseidon2.Hash2(l0, ZeroHash(0))
	if !root0.Equal(&expectedRoot0) {
		t.Fatal("depth-1 root after first insert mismatch")
	}

	// After second insert: root = Hash2(10, 20)
	expectedRoot1 := poseidon2.Hash2(l0, l1)
	if !root1.Equal(&expectedRoot1) {
		t.Fatal("depth-1 root after second insert mismatch")
	}
}

// ---------------------------------------------------------------------------
// Leaf retrieval
// ---------------------------------------------------------------------------

func TestLeaf(t *testing.T) {
	tree, _ := New(10)

	var leaf fr.Element
	leaf.SetUint64(42)
	tree.Insert(leaf)

	got, err := tree.Leaf(0)
	if err != nil {
		t.Fatalf("Leaf(0): %v", err)
	}
	if !got.Equal(&leaf) {
		t.Fatal("Leaf(0) should return inserted value")
	}
}

func TestLeaf_OutOfRange(t *testing.T) {
	tree, _ := New(10)
	_, err := tree.Leaf(0)
	if err == nil {
		t.Fatal("expected error for empty tree")
	}

	var leaf fr.Element
	leaf.SetUint64(1)
	tree.Insert(leaf)

	_, err = tree.Leaf(1)
	if err == nil {
		t.Fatal("expected error for index >= count")
	}
}

// ---------------------------------------------------------------------------
// Proof generation and verification
// ---------------------------------------------------------------------------

func TestPathAndVerify_SingleLeaf(t *testing.T) {
	tree, _ := New(20)

	var leaf fr.Element
	leaf.SetUint64(12345)
	root, _, _ := tree.Insert(leaf)

	proof, err := tree.Path(0)
	if err != nil {
		t.Fatalf("Path: %v", err)
	}
	if !proof.Leaf.Equal(&leaf) {
		t.Fatal("proof leaf mismatch")
	}
	if proof.Index != 0 {
		t.Fatal("proof index mismatch")
	}
	if len(proof.Siblings) != 20 {
		t.Fatalf("expected 20 siblings, got %d", len(proof.Siblings))
	}

	if !VerifyProof(proof, root, 20) {
		t.Fatal("proof should verify")
	}
}

func TestPathAndVerify_MultipleLeaves(t *testing.T) {
	tree, _ := New(10)
	const n = 16

	var roots []fr.Element
	for i := uint64(0); i < n; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 100)
		root, _, _ := tree.Insert(leaf)
		roots = append(roots, root)
	}

	finalRoot := tree.Root()

	// Verify proof for every inserted leaf against the final root
	for i := uint64(0); i < n; i++ {
		proof, err := tree.Path(i)
		if err != nil {
			t.Fatalf("Path(%d): %v", i, err)
		}
		if !VerifyProof(proof, finalRoot, 10) {
			t.Fatalf("proof for leaf %d should verify", i)
		}
	}
}

func TestPathAndVerify_PowerOfTwoLeaves(t *testing.T) {
	// Fill an entire subtree (8 leaves in depth-3 tree)
	tree, _ := New(3)
	for i := uint64(0); i < 8; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		tree.Insert(leaf)
	}

	root := tree.Root()
	for i := uint64(0); i < 8; i++ {
		proof, _ := tree.Path(i)
		if !VerifyProof(proof, root, 3) {
			t.Fatalf("proof for leaf %d failed in full depth-3 tree", i)
		}
	}
}

func TestPath_OutOfRange(t *testing.T) {
	tree, _ := New(10)
	_, err := tree.Path(0)
	if err == nil {
		t.Fatal("expected error for empty tree")
	}

	var leaf fr.Element
	leaf.SetUint64(1)
	tree.Insert(leaf)

	_, err = tree.Path(1)
	if err == nil {
		t.Fatal("expected error for index >= count")
	}
}

func TestVerifyProof_WrongRoot(t *testing.T) {
	tree, _ := New(10)
	var leaf fr.Element
	leaf.SetUint64(42)
	tree.Insert(leaf)

	proof, _ := tree.Path(0)

	var fakeRoot fr.Element
	fakeRoot.SetUint64(999)
	if VerifyProof(proof, fakeRoot, 10) {
		t.Fatal("proof should not verify against wrong root")
	}
}

func TestVerifyProof_WrongDepth(t *testing.T) {
	tree, _ := New(10)
	var leaf fr.Element
	leaf.SetUint64(42)
	root, _, _ := tree.Insert(leaf)
	proof, _ := tree.Path(0)

	if VerifyProof(proof, root, 11) {
		t.Fatal("proof should not verify with wrong depth")
	}
}

func TestVerifyProof_NilProof(t *testing.T) {
	var root fr.Element
	if VerifyProof(nil, root, 10) {
		t.Fatal("nil proof should not verify")
	}
}

func TestVerifyProof_TamperedSibling(t *testing.T) {
	tree, _ := New(10)
	var leaf fr.Element
	leaf.SetUint64(42)
	root, _, _ := tree.Insert(leaf)
	proof, _ := tree.Path(0)

	// Tamper with a sibling
	proof.Siblings[0].SetUint64(9999)
	if VerifyProof(proof, root, 10) {
		t.Fatal("proof should not verify with tampered sibling")
	}
}

func TestVerifyProof_TamperedLeaf(t *testing.T) {
	tree, _ := New(10)
	var leaf fr.Element
	leaf.SetUint64(42)
	root, _, _ := tree.Insert(leaf)
	proof, _ := tree.Path(0)

	// Tamper with the leaf
	proof.Leaf.SetUint64(9999)
	if VerifyProof(proof, root, 10) {
		t.Fatal("proof should not verify with tampered leaf")
	}
}

func TestVerifyProof_TamperedIndex(t *testing.T) {
	tree, _ := New(10)
	for i := uint64(0); i < 4; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		tree.Insert(leaf)
	}
	root := tree.Root()
	proof, _ := tree.Path(0)

	// Tamper with the index
	proof.Index = 1
	if VerifyProof(proof, root, 10) {
		t.Fatal("proof should not verify with tampered index")
	}
}

// ---------------------------------------------------------------------------
// ZeroHash
// ---------------------------------------------------------------------------

func TestZeroHash(t *testing.T) {
	// Level 0 should be zero
	z0 := ZeroHash(0)
	var zero fr.Element
	if !z0.Equal(&zero) {
		t.Fatal("ZeroHash(0) should be zero")
	}

	// Level 1 = Hash2(0, 0)
	expected := poseidon2.Hash2(zero, zero)
	z1 := ZeroHash(1)
	if !z1.Equal(&expected) {
		t.Fatal("ZeroHash(1) mismatch")
	}

	// Level 2 = Hash2(z1, z1)
	expected2 := poseidon2.Hash2(z1, z1)
	z2 := ZeroHash(2)
	if !z2.Equal(&expected2) {
		t.Fatal("ZeroHash(2) mismatch")
	}
}

func TestZeroHash_MaxDepth(t *testing.T) {
	// Should not panic
	z := ZeroHash(MaxDepth)
	// Should be non-zero (hash chain from zero)
	var zero fr.Element
	if z.Equal(&zero) {
		t.Fatal("ZeroHash(MaxDepth) should not be zero")
	}
}

// ---------------------------------------------------------------------------
// Cross-validation with nix-cosmos logic
// ---------------------------------------------------------------------------

func TestInsert_MatchesNixCosmosFrontier(t *testing.T) {
	// Replicate the nix-cosmos frontier algorithm manually and compare roots.
	// This verifies the standalone tree produces identical roots.
	depth := uint32(5)
	tree, _ := New(depth)

	// Insert leaves 1..8 and verify each root matches manual computation
	var frontier [MaxDepth]fr.Element

	for i := uint64(0); i < 8; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)

		// Manual frontier computation
		current := leaf
		idx := i
		for level := uint32(0); level < depth; level++ {
			if idx%2 == 0 {
				frontier[level] = current
				current = poseidon2.Hash2(current, precomputedZeros[level])
			} else {
				current = poseidon2.Hash2(frontier[level], current)
			}
			idx /= 2
		}
		expectedRoot := current

		// Tree computation
		root, _, _ := tree.Insert(leaf)
		if !root.Equal(&expectedRoot) {
			t.Fatalf("root mismatch at insert %d", i)
		}
	}
}

// ---------------------------------------------------------------------------
// Serialization helpers (for interop testing)
// ---------------------------------------------------------------------------

func TestRootBytes(t *testing.T) {
	tree, _ := New(20)
	var leaf fr.Element
	leaf.SetUint64(42)
	tree.Insert(leaf)

	root := tree.Root()
	rootBytes := root.Bytes()
	if len(rootBytes) != 32 {
		t.Fatalf("root bytes length = %d, want 32", len(rootBytes))
	}

	// Round-trip
	var restored fr.Element
	restored.SetBytes(rootBytes[:])
	if !root.Equal(&restored) {
		t.Fatal("root bytes round-trip failed")
	}
}

// ---------------------------------------------------------------------------
// Concurrent access
// ---------------------------------------------------------------------------

func TestConcurrentReads(t *testing.T) {
	tree, _ := New(10)
	for i := uint64(0); i < 16; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		tree.Insert(leaf)
	}
	expectedRoot := tree.Root()

	const goroutines = 16
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx uint64) {
			defer wg.Done()
			root := tree.Root()
			if !root.Equal(&expectedRoot) {
				t.Errorf("concurrent Root() mismatch")
			}
			proof, err := tree.Path(idx % tree.Count())
			if err != nil {
				t.Errorf("concurrent Path: %v", err)
				return
			}
			if !VerifyProof(proof, expectedRoot, 10) {
				t.Errorf("concurrent proof verification failed")
			}
		}(uint64(i))
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

func TestInsert_ZeroLeaf(t *testing.T) {
	tree, _ := New(10)
	var zero fr.Element
	root, index, err := tree.Insert(zero)
	if err != nil {
		t.Fatalf("Insert zero: %v", err)
	}
	if index != 0 {
		t.Fatalf("index = %d, want 0", index)
	}
	// Root should equal the zero root since inserting zero into position 0
	// produces the same tree as the empty tree
	emptyRoot := ZeroHash(10)
	if !root.Equal(&emptyRoot) {
		t.Fatal("inserting zero leaf should produce the empty root")
	}
}

func TestInsert_LargeFieldElement(t *testing.T) {
	tree, _ := New(10)
	// Use a large field element (close to the modulus)
	var large fr.Element
	large.SetBytes(bytes.Repeat([]byte{0xff}, 32))

	_, _, err := tree.Insert(large)
	if err != nil {
		t.Fatalf("Insert large: %v", err)
	}

	proof, _ := tree.Path(0)
	root := tree.Root()
	if !VerifyProof(proof, root, 10) {
		t.Fatal("proof for large element should verify")
	}
}

func TestInsert_ConsecutiveOddEven(t *testing.T) {
	// Specifically tests the left/right child logic in frontier approach
	tree, _ := New(4)
	for i := uint64(0); i < 10; i++ {
		var leaf fr.Element
		leaf.SetUint64(i * 7) // arbitrary values
		tree.Insert(leaf)
	}

	root := tree.Root()
	for i := uint64(0); i < 10; i++ {
		proof, _ := tree.Path(i)
		if !VerifyProof(proof, root, 4) {
			t.Fatalf("proof for leaf %d failed", i)
		}
	}
}

func TestMultipleTreesSameDepth(t *testing.T) {
	// Different contents should produce different roots
	t1, _ := New(10)
	t2, _ := New(10)

	var l1, l2 fr.Element
	l1.SetUint64(1)
	l2.SetUint64(2)

	t1.Insert(l1)
	t2.Insert(l2)

	r1 := t1.Root()
	r2 := t2.Root()
	if r1.Equal(&r2) {
		t.Fatal("different leaves should produce different roots")
	}
}
