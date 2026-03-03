package merkle

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func BenchmarkInsert_Depth20(b *testing.B) {
	tree, _ := New(20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var leaf fr.Element
		leaf.SetUint64(uint64(i))
		tree.Insert(leaf)
	}
}

func BenchmarkInsert_Depth32(b *testing.B) {
	tree, _ := New(32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var leaf fr.Element
		leaf.SetUint64(uint64(i))
		tree.Insert(leaf)
	}
}

func BenchmarkPath_Depth20(b *testing.B) {
	tree, _ := New(20)
	// Pre-insert some leaves
	for i := uint64(0); i < 100; i++ {
		var leaf fr.Element
		leaf.SetUint64(i + 1)
		tree.Insert(leaf)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tree.Path(uint64(i) % 100)
	}
}

func BenchmarkVerifyProof_Depth20(b *testing.B) {
	tree, _ := New(20)
	var leaf fr.Element
	leaf.SetUint64(42)
	tree.Insert(leaf)
	root := tree.Root()
	proof, _ := tree.Path(0)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		VerifyProof(proof, root, 20)
	}
}

func BenchmarkVerifyProof_Depth32(b *testing.B) {
	tree, _ := New(32)
	var leaf fr.Element
	leaf.SetUint64(42)
	tree.Insert(leaf)
	root := tree.Root()
	proof, _ := tree.Path(0)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		VerifyProof(proof, root, 32)
	}
}
