# poseidon2-merkle-go

Append-only incremental Merkle tree with [Poseidon2](https://github.com/nixprotocol/poseidon2-go) hashing over the BN254 scalar field.

This is a pure in-memory implementation of the **frontier (incremental) Merkle tree** algorithm used in [Tornado Cash](https://github.com/tornadocash/tornado-core), [Semaphore](https://semaphore.pse.dev/), and other zero-knowledge privacy protocols. It produces identical roots to the NixProtocol on-chain tree.

## Features

- **O(depth) insert** — frontier approach stores one value per level
- **O(depth) proof generation** — sparse node storage enables Merkle path extraction
- **Zero-allocation verification** — `VerifyProof` allocates nothing
- **Configurable depth** — 1 to 40 levels (up to 2^40 leaves)
- **No storage dependencies** — pure Go, no database or blockchain coupling

## Installation

```bash
go get github.com/nixprotocol/poseidon2-merkle-go
```

## Usage

```go
package main

import (
    "fmt"

    "github.com/consensys/gnark-crypto/ecc/bn254/fr"
    merkle "github.com/nixprotocol/poseidon2-merkle-go"
)

func main() {
    // Create a depth-20 tree (up to 1M leaves)
    tree, err := merkle.New(20)
    if err != nil {
        panic(err)
    }

    // Insert a leaf
    var leaf fr.Element
    leaf.SetUint64(42)
    root, index, err := tree.Insert(leaf)
    if err != nil {
        panic(err)
    }
    fmt.Printf("Leaf %d, Root: %s\n", index, root.String())

    // Generate a Merkle inclusion proof
    proof, err := tree.Path(0)
    if err != nil {
        panic(err)
    }

    // Verify the proof
    valid := merkle.VerifyProof(proof, root, 20)
    fmt.Println("Valid:", valid) // true
}
```

## API

| Function / Type | Description |
|---|---|
| `New(depth) (*Tree, error)` | Create an empty tree with the given depth (1–40) |
| `Tree.Insert(leaf) (root, index, error)` | Append a leaf, return new root and leaf index |
| `Tree.Root() fr.Element` | Current Merkle root |
| `Tree.Path(index) (*Proof, error)` | Generate inclusion proof for a leaf |
| `Tree.Leaf(index) (fr.Element, error)` | Retrieve a previously inserted leaf |
| `Tree.Count() uint64` | Number of inserted leaves |
| `Tree.NextIndex() uint64` | Index that will be assigned to the next leaf |
| `Tree.Depth() uint32` | Tree depth |
| `VerifyProof(proof, root, depth) bool` | Verify a Merkle inclusion proof (standalone) |
| `ZeroHash(level) fr.Element` | Precomputed root of an empty subtree at the given level |

## Algorithm

The tree uses the **frontier approach** (also called incremental Merkle tree):

1. **Insert**: Walk from leaf to root. At each level:
   - If current index is **even** (left child): store hash as frontier, pair with zero sibling
   - If current index is **odd** (right child): pair with stored frontier
2. **Storage**: Only one "frontier" value per level + sparse map of computed nodes
3. **Proof**: Look up sibling at each level from the sparse node map; missing nodes are zero subtrees

This matches the algorithm used in Tornado Cash, Semaphore, and the NixProtocol on-chain Cosmos SDK keeper.

## Threat Model

### What this library does

- Constructs append-only Merkle trees using Poseidon2 as the internal hash
- Generates Merkle inclusion proofs (sibling paths)
- Verifies proofs against a given root

### Trust boundaries

| Input | Trust level | Validation |
|---|---|---|
| Leaves to insert | Application data | Accepted as-is (any field element is valid) |
| Proof from untrusted source | Untrusted | `VerifyProof` validates all fields; returns false on any mismatch |
| Root from untrusted source | Untrusted | Application must compare against known-good roots |

### Assumptions

- **Poseidon2 collision resistance**: Tree security relies on [poseidon2-go](https://github.com/nixprotocol/poseidon2-go) being collision-resistant
- **No concurrent writes**: The tree is not safe for concurrent `Insert` calls. Use a mutex if needed. Concurrent reads (`Root`, `Path`, `Leaf`) after all inserts are safe.
- **Append-only**: Leaves cannot be updated or deleted after insertion

### Out of scope

- Persistent storage (the tree is in-memory only)
- Nullifier tracking (application-level concern)
- Root history / race condition prevention (application-level concern)

## Security Best Practices

1. **Compare roots against a trusted source** — `VerifyProof` only checks that the proof is internally consistent with the given root. Your application must verify the root itself is legitimate.

2. **Do not share Tree instances across goroutines during writes** — `Insert` is not thread-safe. Wrap with a `sync.Mutex` if concurrent inserts are needed.

3. **Use depth >= 20 for production** — smaller depths limit the number of leaves and may be insufficient for real-world use.

## Integration Guide

### Client-side proof generation (for ZK circuits)

```go
// Build tree from on-chain commitment events
tree, _ := merkle.New(32)
for _, commitment := range onChainCommitments {
    var leaf fr.Element
    leaf.SetBytes(commitment)
    tree.Insert(leaf)
}

// Generate proof for your leaf
proof, _ := tree.Path(myLeafIndex)

// Feed proof.Siblings and proof.Index into your ZK circuit
// as the Merkle path witness
```

### Verifying proofs off-chain

```go
// Standalone verification — no tree instance needed
valid := merkle.VerifyProof(proof, expectedRoot, 32)
```

### Cosmos SDK integration

For on-chain use, wrap the tree with a Cosmos SDK KVStore for persistence. See [nix-cosmos](https://github.com/nixprotocol/nix-cosmos) for a reference implementation using the frontier approach with store-backed persistence, root history ring buffer, nullifier tracking, and duplicate commitment detection.

## Performance

Benchmarks on Apple M1 Pro:

| Operation | Depth | Time | Allocs |
|---|---|---|---|
| Insert | 20 | ~254 µs | 0 |
| Insert | 32 | ~402 µs | 0 |
| Path (proof gen) | 20 | ~0.4 µs | 2 |
| VerifyProof | 20 | ~236 µs | 0 |
| VerifyProof | 32 | ~389 µs | 0 |

Run benchmarks yourself:

```bash
go test -bench=. -benchmem
```

## Testing

```bash
# Unit tests (96%+ coverage)
go test -v ./...

# Coverage report
go test -coverprofile=cover.out ./... && go tool cover -html=cover.out

# Fuzz testing
go test -fuzz=FuzzInsertAndVerify -fuzztime=30s
go test -fuzz=FuzzVerifyProof -fuzztime=30s

# Benchmarks
go test -bench=. -benchmem
```

## Dependencies

Only two external dependencies:

- [`gnark-crypto`](https://github.com/consensys/gnark-crypto) — BN254 field arithmetic (`fr.Element`)
- [`poseidon2-go`](https://github.com/nixprotocol/poseidon2-go) — Poseidon2 hash function

## License

Apache 2.0 — See [LICENSE](LICENSE).

## Author

[NixProtocol](https://nixprotocol.com) ([GitHub](https://github.com/nixprotocol))
