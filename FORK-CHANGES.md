# Fork changes

This fork of [jamesbachini/Noir-Groth16](https://github.com/jamesbachini/Noir-Groth16)
adds support for large, older-Noir-version circuits, and fixes a correctness
bug in the Circom-format export. It was built to unblock two Solana ZK
tutorial projects:

- [noir-zkemail-groth16-solana](https://github.com/Jesserc/noir-zkemail-groth16-solana) — an email-DKIM circuit (zkemail.nr v2.0.0) targeting `nargo 1.0.0-beta.5`, ~18.4M constraints
- [noir-zkpassport-groth16-solana](https://github.com/Jesserc/noir-zkpassport-groth16-solana) — a passport SOD-integrity circuit, ~1.9M constraints

All changes are additive or bug fixes; nothing in the original pipeline for
already-supported circuits is removed.

> Unfamiliar with terms like ACIR, ACVM, witness materialization, or C-term
> wires? [CONCEPTS.md](https://github.com/Jesserc/noir-zkemail-groth16-solana/blob/main/CONCEPTS.md)
> in the zkemail project defines every term used below, in the order you
> need it, then re-explains all four changes below in plain language.

## 1. `nargo 1.0.0-beta.5` compatibility

Upstream only parses ACIR/Brillig bytecode from nargo `1.0.0-beta.19`,
`1.0.0-beta.18`, and `0.46.0`. zkemail.nr v2.0.0 only compiles under
`beta.5`, and the bytecode format changed enough between beta.5 and beta.19
that feeding one into the other's ACVM fails outright.

- **`crates/noir-acir`**: added a `beta5_program` field to `Artifact`.
  `deserialize_program_base64_compatible` now also tries the beta.5 variant
  layout and, on success, keeps the original beta.5 program alongside the
  upgraded one so witness generation can use whichever one is compatible.
- **`crates/noir-witness`**: added `solve_witness_beta5`, which runs a
  beta.5 ACVM and beta.5 bn254 blackbox solver against the beta.5 program,
  then converts the result into the crate's normal field types. This avoids
  having to transpile beta.5 Brillig bytecode into the beta.19 encoding.

## 2. Witness materialization for very large circuits

**`crates/noir-r1cs`**, `materialize_witness_state`:

- Replaced an O(n²) constraint-rescan loop with worklist-driven propagation
  (a `wire -> constraints` reverse index plus a `VecDeque` worklist). The
  old loop didn't finish in 30+ minutes on a 13.6M-constraint circuit; the
  new one finishes in a few minutes.
- Some ACIR opcodes (e.g. `MultiScalarMul` with all scalar selectors zero)
  produce intermediate wires that never appear as a C-term in any
  constraint, so the solver has no equation to derive them from. After the
  main solve loop stalls, any still-unknown wire that never appears as a
  C-term is set to 0 (provably safe, since no constraint's output depends
  on it) and solving resumes. This breaks "2-unknown" deadlocks that
  otherwise made large circuits with elliptic-curve blackboxes unsolvable.
- `validate_hint_output_constraints` was only treating A-row appearances as
  "constrained"; range-check decompositions place the checked wire in the
  C row, so it was rejecting valid witnesses. Fixed to check A, B, and C,
  and rewritten from O(n²) to linear time using precomputed wire sets.

## 3. Public-input ordering fix (correctness bug)

**`crates/noir-r1cs`**: the Circom `.r1cs`/`.wtns` file formats require
declared public wires to occupy wires `1..=n_public` — but `write_r1cs_binary`
used an identity wire mapping, so whatever ACIR happened to number first
ended up being treated as "public" by every downstream Circom-compatible
consumer (snarkjs, arkworks/ark-circom).

Concretely, on the zkemail circuit this meant the exported "public inputs"
were actually the first three bytes of the email header (`'f'`, `'r'`, `'o'`
from `"from:"`) instead of the circuit's real public outputs (a DKIM key
hash, a domain hash, etc.). Any proof or verification key produced before
this fix verifies the wrong statement.

Fix: `R1csSystem` now records `public_wires` (the ACIR-declared public wires,
in order) during lowering. `circom_wire_permutation()` builds a mapping that
moves those wires to `1..=n_public`, keeping wire 0 as the constant and all
remaining wires in their relative order. `write_r1cs_binary` applies this
permutation to every constraint row, and a new
`permute_witness_for_circom()` applies the same permutation to the witness
vector before it's written to `.wtns` (wired up in `noir-cli`'s `interop`
command) so the R1CS and witness stay consistent.

## 4. Zero-output `BrilligCall` opcodes

**`crates/noir-r1cs`**: lowering rejected any `BrilligCall` with no output
witnesses and a non-constant-zero predicate, which one of the tutorial
circuits happened to emit for a side-effect-only unconstrained call. Such a
call cannot affect any witness value (it has no outputs), so it cannot
affect circuit soundness either — it now lowers as a no-op instead of
aborting the whole compilation.

## Where things stand

These changes were validated end-to-end: circuits compile, R1CS/witness
generation completes, arkworks-based Groth16 proving succeeds, and the
resulting proofs verify both locally and on a Solana test validator (see the
two linked projects above for exact commands and test output).

They have not been tested against the full upstream test suite beyond what
was needed to unblock these two circuits, so treat the beta.5 path and the
zero-output `BrilligCall` handling as targeted fixes rather than a general
audit of those code paths.
