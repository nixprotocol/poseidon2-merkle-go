package merkle

import (
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// SafeTree wraps a [Tree] with a [sync.RWMutex] for concurrent access.
// Writes ([SafeTree.Insert]) acquire an exclusive lock. Reads ([SafeTree.Root],
// [SafeTree.Path], [SafeTree.Leaf], etc.) acquire a shared read lock.
type SafeTree struct {
	mu   sync.RWMutex
	tree *Tree
}

// NewSafe creates a new thread-safe empty Merkle tree with the given depth.
// Returns [ErrDepthOutOfRange] if depth is invalid.
func NewSafe(depth uint32) (*SafeTree, error) {
	tree, err := New(depth)
	if err != nil {
		return nil, err
	}
	return &SafeTree{tree: tree}, nil
}

// Depth returns the tree depth.
func (st *SafeTree) Depth() uint32 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Depth()
}

// NextIndex returns the index that will be assigned to the next inserted leaf.
func (st *SafeTree) NextIndex() uint64 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.NextIndex()
}

// Count returns the number of leaves inserted so far.
func (st *SafeTree) Count() uint64 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Count()
}

// Capacity returns the maximum number of leaves the tree can hold.
func (st *SafeTree) Capacity() uint64 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Capacity()
}

// Root returns the current Merkle root.
func (st *SafeTree) Root() fr.Element {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Root()
}

// Leaf returns the leaf at the given index.
func (st *SafeTree) Leaf(index uint64) (fr.Element, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Leaf(index)
}

// Insert appends a leaf to the tree. This acquires an exclusive write lock.
// Returns [ErrTreeFull] if the tree has reached its maximum capacity.
func (st *SafeTree) Insert(leaf fr.Element) (root fr.Element, index uint64, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.tree.Insert(leaf)
}

// InsertBatch appends multiple leaves in a single write-locked critical section.
// This is more efficient than calling [SafeTree.Insert] in a loop because it
// acquires the lock only once.
// Returns the final root and the index of the first inserted leaf.
// If any insert fails (e.g. tree full), it returns the error and the tree
// retains all successfully inserted leaves up to that point.
func (st *SafeTree) InsertBatch(leaves []fr.Element) (root fr.Element, firstIndex uint64, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if len(leaves) == 0 {
		return st.tree.Root(), st.tree.count, nil
	}

	firstIndex = st.tree.count
	for _, leaf := range leaves {
		root, _, err = st.tree.Insert(leaf)
		if err != nil {
			return root, firstIndex, err
		}
	}
	return root, firstIndex, nil
}

// Path generates a Merkle inclusion proof for the leaf at the given index.
func (st *SafeTree) Path(index uint64) (*Proof, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Path(index)
}

// Marshal serializes the tree state under a read lock.
func (st *SafeTree) Marshal() []byte {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.tree.Marshal()
}

// UnmarshalSafe restores a [SafeTree] from a snapshot produced by [SafeTree.Marshal].
func UnmarshalSafe(data []byte) (*SafeTree, error) {
	tree, err := Unmarshal(data)
	if err != nil {
		return nil, err
	}
	return &SafeTree{tree: tree}, nil
}
