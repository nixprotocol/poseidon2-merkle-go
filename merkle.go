// Package merkle provides an append-only incremental Merkle tree using Poseidon2
// as the hash function over the BN254 scalar field.
//
// The tree uses the frontier (incremental) approach from Tornado Cash / Semaphore:
// only one value per level is stored as "frontier", making insertions O(depth).
// A sparse node map is also maintained so that Merkle inclusion proofs can be
// generated for any previously inserted leaf.
//
// This is a pure in-memory implementation with no storage dependencies, suitable
// for client-side proof generation, testing, and any application that needs a
// ZK-friendly Merkle tree.
//
// For concurrent access, use [SafeTree] which wraps [Tree] with a [sync.RWMutex].
//
// For persistence, use [Tree.Marshal] and [Unmarshal] to serialize/deserialize
// the tree state.
package merkle

import (
	"encoding/binary"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	poseidon2 "github.com/nixprotocol/poseidon2-go"
)

// MaxDepth is the maximum supported tree depth.
const MaxDepth = 40

// precomputedZeros[i] is the root of an empty subtree of height i.
// zeros[0] = 0 (empty leaf), zeros[i] = Hash2(zeros[i-1], zeros[i-1]).
var precomputedZeros [MaxDepth + 1]fr.Element

func init() {
	for i := 1; i <= MaxDepth; i++ {
		precomputedZeros[i] = poseidon2.Hash2(precomputedZeros[i-1], precomputedZeros[i-1])
	}
}

// ZeroHash returns the root of an empty subtree at the given level.
// Level 0 is the leaf level (returns zero). Level d is the root of a depth-d
// empty tree. Panics if level > [MaxDepth].
func ZeroHash(level uint32) fr.Element {
	return precomputedZeros[level]
}

// nodeKey identifies a node in the sparse tree by level and horizontal index.
type nodeKey struct {
	level uint32
	index uint64
}

// Tree is an append-only incremental Merkle tree using Poseidon2 hashing.
//
// The tree supports two operations: [Tree.Insert] appends a new leaf and returns
// the updated root, and [Tree.Path] generates a Merkle inclusion proof for any
// previously inserted leaf.
//
// Tree is NOT safe for concurrent use. For concurrent access, use [SafeTree].
type Tree struct {
	depth    uint32
	count    uint64
	frontier [MaxDepth]fr.Element
	nodes    map[nodeKey]fr.Element
}

// New creates a new empty Merkle tree with the given depth.
// The tree can hold up to 2^depth leaves. Depth must be between 1 and [MaxDepth].
// Returns [ErrDepthOutOfRange] if depth is invalid.
func New(depth uint32) (*Tree, error) {
	if depth == 0 || depth > MaxDepth {
		return nil, &depthOutOfRangeError{depth: depth}
	}
	return &Tree{
		depth: depth,
		nodes: make(map[nodeKey]fr.Element),
	}, nil
}

// Depth returns the tree depth.
func (t *Tree) Depth() uint32 { return t.depth }

// NextIndex returns the index that will be assigned to the next inserted leaf.
func (t *Tree) NextIndex() uint64 { return t.count }

// Count returns the number of leaves inserted so far.
func (t *Tree) Count() uint64 { return t.count }

// Capacity returns the maximum number of leaves the tree can hold (2^depth).
func (t *Tree) Capacity() uint64 { return uint64(1) << t.depth }

// Root returns the current Merkle root. For an empty tree, this is the root of
// a tree where all leaves are zero (precomputedZeros[depth]).
func (t *Tree) Root() fr.Element {
	if t.count == 0 {
		return precomputedZeros[t.depth]
	}
	if v, ok := t.nodes[nodeKey{level: t.depth, index: 0}]; ok {
		return v
	}
	return precomputedZeros[t.depth]
}

// Leaf returns the leaf at the given index.
// Returns [ErrIndexOutOfRange] if the index is >= [Tree.Count].
func (t *Tree) Leaf(index uint64) (fr.Element, error) {
	if index >= t.count {
		return fr.Element{}, &indexOutOfRangeError{index: index, count: t.count}
	}
	if v, ok := t.nodes[nodeKey{level: 0, index: index}]; ok {
		return v, nil
	}
	return fr.Element{}, nil
}

// Insert appends a leaf to the tree using the frontier approach.
// Returns the new root and the leaf index.
// Returns [ErrTreeFull] if the tree has reached its maximum capacity.
func (t *Tree) Insert(leaf fr.Element) (root fr.Element, index uint64, err error) {
	maxLeaves := uint64(1) << t.depth
	if t.count >= maxLeaves {
		return fr.Element{}, 0, &treeFullError{max: maxLeaves}
	}

	index = t.count

	// Store the leaf
	t.nodes[nodeKey{level: 0, index: index}] = leaf

	// Walk up the tree using the frontier approach
	current := leaf
	idx := index
	for level := uint32(0); level < t.depth; level++ {
		if idx%2 == 0 {
			// Left child: store current as frontier, hash with zero sibling
			t.frontier[level] = current
			current = poseidon2.Hash2(current, precomputedZeros[level])
		} else {
			// Right child: hash with stored frontier (left sibling)
			current = poseidon2.Hash2(t.frontier[level], current)
		}
		// Store the computed parent node
		parentIndex := idx / 2
		t.nodes[nodeKey{level: level + 1, index: parentIndex}] = current
		idx = parentIndex
	}

	t.count++
	return current, index, nil
}

// Proof holds a Merkle inclusion proof: the leaf value, its index, and the
// sibling hashes from leaf level to root.
type Proof struct {
	// Leaf is the value at the proven position.
	Leaf fr.Element
	// Index is the leaf position in the tree.
	Index uint64
	// Siblings contains one hash per level, from level 0 (leaf level) up to
	// level depth-1. Siblings[i] is the sibling node at level i.
	Siblings []fr.Element
}

// Path generates a Merkle inclusion proof for the leaf at the given index.
// Returns [ErrIndexOutOfRange] if the index is >= [Tree.Count].
func (t *Tree) Path(index uint64) (*Proof, error) {
	if index >= t.count {
		return nil, &indexOutOfRangeError{index: index, count: t.count}
	}

	leaf, _ := t.Leaf(index)
	siblings := make([]fr.Element, t.depth)

	idx := index
	for level := uint32(0); level < t.depth; level++ {
		var siblingIdx uint64
		if idx%2 == 0 {
			siblingIdx = idx + 1
		} else {
			siblingIdx = idx - 1
		}

		if v, ok := t.nodes[nodeKey{level: level, index: siblingIdx}]; ok {
			siblings[level] = v
		} else {
			siblings[level] = precomputedZeros[level]
		}

		idx /= 2
	}

	return &Proof{
		Leaf:     leaf,
		Index:    index,
		Siblings: siblings,
	}, nil
}

// VerifyProof checks a Merkle inclusion proof against the given root and depth.
// This is a standalone function — it does not require a [Tree] instance.
func VerifyProof(proof *Proof, root fr.Element, depth uint32) bool {
	if proof == nil || uint32(len(proof.Siblings)) != depth {
		return false
	}

	current := proof.Leaf
	idx := proof.Index
	for level := uint32(0); level < depth; level++ {
		if idx%2 == 0 {
			current = poseidon2.Hash2(current, proof.Siblings[level])
		} else {
			current = poseidon2.Hash2(proof.Siblings[level], current)
		}
		idx /= 2
	}

	return current.Equal(&root)
}

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

// snapshotMagic identifies a serialized tree snapshot.
var snapshotMagic = [4]byte{'M', 'K', 'L', '1'}

// Marshal serializes the tree state into a binary format suitable for
// persistence. The snapshot can be restored with [Unmarshal].
//
// Wire format:
//
//	[4]  magic "MKL1"
//	[4]  depth    (big-endian uint32)
//	[8]  count    (big-endian uint64)
//	[depth * 32]  frontier elements
//	[8]  numNodes (big-endian uint64)
//	for each node:
//	  [4]  level   (big-endian uint32)
//	  [8]  index   (big-endian uint64)
//	  [32] value   (fr.Element bytes)
func (t *Tree) Marshal() []byte {
	numNodes := uint64(len(t.nodes))
	// Header: 4 magic + 4 depth + 8 count = 16
	// Frontier: depth * 32
	// Nodes header: 8
	// Nodes: numNodes * (4 + 8 + 32) = numNodes * 44
	size := 16 + int(t.depth)*32 + 8 + int(numNodes)*44
	buf := make([]byte, 0, size)

	// Magic
	buf = append(buf, snapshotMagic[:]...)

	// Depth
	var tmp [8]byte
	binary.BigEndian.PutUint32(tmp[:4], t.depth)
	buf = append(buf, tmp[:4]...)

	// Count
	binary.BigEndian.PutUint64(tmp[:8], t.count)
	buf = append(buf, tmp[:8]...)

	// Frontier
	for i := uint32(0); i < t.depth; i++ {
		b := t.frontier[i].Bytes()
		buf = append(buf, b[:]...)
	}

	// Node count
	binary.BigEndian.PutUint64(tmp[:8], numNodes)
	buf = append(buf, tmp[:8]...)

	// Nodes
	for k, v := range t.nodes {
		binary.BigEndian.PutUint32(tmp[:4], k.level)
		buf = append(buf, tmp[:4]...)
		binary.BigEndian.PutUint64(tmp[:8], k.index)
		buf = append(buf, tmp[:8]...)
		b := v.Bytes()
		buf = append(buf, b[:]...)
	}

	return buf
}

// Unmarshal restores a tree from a snapshot produced by [Tree.Marshal].
// Returns [ErrInvalidSnapshot] if the data is malformed or inconsistent.
func Unmarshal(data []byte) (*Tree, error) {
	if len(data) < 16 {
		return nil, &snapshotError{msg: "data too short for header"}
	}

	// Magic
	if data[0] != snapshotMagic[0] || data[1] != snapshotMagic[1] ||
		data[2] != snapshotMagic[2] || data[3] != snapshotMagic[3] {
		return nil, &snapshotError{msg: "bad magic"}
	}

	// Depth
	depth := binary.BigEndian.Uint32(data[4:8])
	if depth == 0 || depth > MaxDepth {
		return nil, &snapshotError{msg: fmt.Sprintf("invalid depth %d", depth)}
	}

	// Count
	count := binary.BigEndian.Uint64(data[8:16])
	maxLeaves := uint64(1) << depth
	if count > maxLeaves {
		return nil, &snapshotError{msg: fmt.Sprintf("count %d exceeds capacity %d", count, maxLeaves)}
	}

	offset := 16

	// Frontier
	frontierSize := int(depth) * 32
	if len(data) < offset+frontierSize {
		return nil, &snapshotError{msg: "data too short for frontier"}
	}
	var frontier [MaxDepth]fr.Element
	for i := uint32(0); i < depth; i++ {
		frontier[i].SetBytes(data[offset : offset+32])
		offset += 32
	}

	// Node count
	if len(data) < offset+8 {
		return nil, &snapshotError{msg: "data too short for node count"}
	}
	numNodes := binary.BigEndian.Uint64(data[offset : offset+8])
	offset += 8

	// Nodes
	//
	// Bound numNodes BEFORE multiplying: int(numNodes)*44 overflows for large
	// attacker-supplied counts, wrapping to a small or negative value that
	// passes the length guard and then reads out of bounds.
	const nodeRecordSize = 44
	if numNodes > uint64((len(data)-offset)/nodeRecordSize) {
		return nil, &snapshotError{msg: "data too short for nodes"}
	}
	nodesSize := int(numNodes) * nodeRecordSize
	if len(data) < offset+nodesSize {
		return nil, &snapshotError{msg: "data too short for nodes"}
	}
	nodes := make(map[nodeKey]fr.Element, numNodes)
	for i := uint64(0); i < numNodes; i++ {
		level := binary.BigEndian.Uint32(data[offset : offset+4])
		offset += 4
		index := binary.BigEndian.Uint64(data[offset : offset+8])
		offset += 8
		var val fr.Element
		val.SetBytes(data[offset : offset+32])
		offset += 32

		if level > depth {
			return nil, &snapshotError{msg: fmt.Sprintf("node level %d exceeds depth %d", level, depth)}
		}
		nodes[nodeKey{level: level, index: index}] = val
	}

	return &Tree{
		depth:    depth,
		count:    count,
		frontier: frontier,
		nodes:    nodes,
	}, nil
}
