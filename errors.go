package merkle

import (
	"errors"
	"fmt"
)

// Sentinel errors returned by tree operations. Use [errors.Is] to check:
//
//	if errors.Is(err, merkle.ErrTreeFull) { ... }
var (
	// ErrTreeFull is returned by [Tree.Insert] when the tree has reached its
	// maximum capacity of 2^depth leaves.
	ErrTreeFull = errors.New("merkle: tree is full")

	// ErrIndexOutOfRange is returned by [Tree.Leaf] and [Tree.Path] when the
	// requested leaf index is >= the number of inserted leaves.
	ErrIndexOutOfRange = errors.New("merkle: index out of range")

	// ErrDepthOutOfRange is returned by [New] when the depth is 0 or exceeds
	// [MaxDepth].
	ErrDepthOutOfRange = errors.New("merkle: depth out of range")

	// ErrInvalidSnapshot is returned by [Unmarshal] when the serialized data
	// is malformed or inconsistent.
	ErrInvalidSnapshot = errors.New("merkle: invalid snapshot")
)

// treeFullError wraps [ErrTreeFull] with the specific capacity.
type treeFullError struct {
	max uint64
}

func (e *treeFullError) Error() string {
	return fmt.Sprintf("merkle: tree is full (max %d leaves)", e.max)
}

func (e *treeFullError) Unwrap() error { return ErrTreeFull }

// indexOutOfRangeError wraps [ErrIndexOutOfRange] with the specific index and count.
type indexOutOfRangeError struct {
	index uint64
	count uint64
}

func (e *indexOutOfRangeError) Error() string {
	return fmt.Sprintf("merkle: leaf index %d out of range (count=%d)", e.index, e.count)
}

func (e *indexOutOfRangeError) Unwrap() error { return ErrIndexOutOfRange }

// depthOutOfRangeError wraps [ErrDepthOutOfRange] with the specific depth.
type depthOutOfRangeError struct {
	depth uint32
}

func (e *depthOutOfRangeError) Error() string {
	return fmt.Sprintf("merkle: depth must be between 1 and %d, got %d", MaxDepth, e.depth)
}

func (e *depthOutOfRangeError) Unwrap() error { return ErrDepthOutOfRange }

// snapshotError wraps [ErrInvalidSnapshot] with a descriptive message.
type snapshotError struct {
	msg string
}

func (e *snapshotError) Error() string {
	return fmt.Sprintf("merkle: invalid snapshot: %s", e.msg)
}

func (e *snapshotError) Unwrap() error { return ErrInvalidSnapshot }
