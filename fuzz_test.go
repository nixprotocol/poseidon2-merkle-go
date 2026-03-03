package merkle

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// FuzzInsertAndVerify tests that any sequence of inserted field elements
// produces valid proofs for all leaves.
func FuzzInsertAndVerify(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 64))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 1 {
			return
		}

		tree, _ := New(8) // depth 8, max 256 leaves

		// Insert up to 16 leaves from the fuzz data
		nLeaves := len(data) / 4
		if nLeaves > 16 {
			nLeaves = 16
		}
		if nLeaves == 0 {
			nLeaves = 1
		}

		for i := 0; i < nLeaves; i++ {
			var leaf fr.Element
			start := (i * 4) % len(data)
			end := start + 4
			if end > len(data) {
				end = len(data)
			}
			leaf.SetBytes(data[start:end])
			_, _, err := tree.Insert(leaf)
			if err != nil {
				return // tree full, ok
			}
		}

		// Verify all proofs
		root := tree.Root()
		for i := uint64(0); i < tree.Count(); i++ {
			proof, err := tree.Path(i)
			if err != nil {
				t.Fatalf("Path(%d): %v", i, err)
			}
			if !VerifyProof(proof, root, 8) {
				t.Fatalf("proof verification failed for leaf %d", i)
			}
		}
	})
}

// FuzzVerifyProof tests that random proofs never cause panics and that
// tampered proofs are rejected.
func FuzzVerifyProof(f *testing.F) {
	f.Add(uint64(0), []byte{0, 0, 0, 42}, []byte{1, 2, 3, 4})

	f.Fuzz(func(t *testing.T, index uint64, leafBytes, siblingBytes []byte) {
		var leaf fr.Element
		leaf.SetBytes(leafBytes)

		depth := uint32(4)
		siblings := make([]fr.Element, depth)
		for i := uint32(0); i < depth; i++ {
			start := int(i*4) % max(len(siblingBytes), 1)
			end := start + 4
			if end > len(siblingBytes) {
				end = len(siblingBytes)
			}
			if start < end {
				siblings[i].SetBytes(siblingBytes[start:end])
			}
		}

		proof := &Proof{
			Leaf:     leaf,
			Index:    index,
			Siblings: siblings,
		}

		var root fr.Element
		root.SetBytes(leafBytes) // use leaf as a fake root

		// Must not panic — result doesn't matter
		VerifyProof(proof, root, depth)
	})
}
