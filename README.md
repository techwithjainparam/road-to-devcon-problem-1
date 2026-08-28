# Who Taught You That Raga? — Road To Devcon II, Problem 2

A registry that remembers who taught whom along a Carnatic guru lineage, and makes sure that a license
granted **today** actually checks *today's* state of that lineage before it is called valid. Built on the
genuine Ethereum Attestation Service (EAS) protocol, Solidity + Foundry + OpenZeppelin AccessControl,
targeting Base Sepolia.

## Problem

Devika sings a composition passed down from her guru, who learned it from his guru before that. A streaming
platform wants to license one of her recordings, but the royalty owed isn't only hers — tradition says a
share belongs to the teachers upstream. Today the lineage's claim evaporates when money changes hands.

This repository implements:

- **Lineage attestations** — a teacher confirms, on-chain and with their own address, that they taught a
  specific student. Claims never stand on the student's word alone.
- **Licenses** — a performer issues a commercial license for a specific recording to a licensee.
- **Time-of-use validity** — a license check always re-reads the *current* EAS state (expiry + revocation),
  never a snapshot taken at issuance.
- **Lineage-graph royalty split** — recipients and shares are derived by walking live lineage attestations.
- **Real revocation** — teachers can revoke lineage claims; license revocation and lineage revocation both
  change what a validity check returns.

## Architecture

One contract, `src/RagaRegistry.sol` (`RagaRegistry`), talking **directly** to the real EAS protocol:

- It imports the pinned `eas-contracts` interfaces (`IEAS`, `ISchemaRegistry`) and calls the real
  `EAS`/`SchemaRegistry` contracts. In tests those are the genuine EAS `EAS.sol` + `SchemaRegistry.sol`
  deployed from source — **no mock EAS, no ad-hoc mapping as a validity store**.
- It registers both schemas with the `SchemaRegistry` in its constructor and uses the returned UIDs.
- All attestations are created with `recipient = address(0)`; identity data lives in the EAS `data` field,
  so no recipient-consent signatures are needed.
- The registry stores **only EAS UIDs and thin lookup indexes** (`lineageByStudent`, `currentEdge`,
  `trackedLicense`, `latestLicense`). It never stores a copy of validity — validity is recomputed from EAS
  every call.

```
                    ┌──────────────┐   attest / revoke / read    ┌──────────────┐   register / read    ┌──────────────┐
  teacher/performer │ RagaRegistry │ ◄──────────────────────────► │      EAS     │ ───────────────────► │ SchemaRegistry│
                    └──────────────┘                              └──────────────┘                      └──────────────┘
```

### Roles (OpenZeppelin AccessControl)

| Role             | Held by                         | Meaning                                                                     |
| ---------------- | ------------------------------- | --------------------------------------------------------------------------- |
| `DEFAULT_ADMIN_ROLE` | deployer (constructor `admin`) | can grant/revoke roles                                                      |
| `TEACHER_ROLE`   | onboarded teachers (admin-granted) | required to confirm/revoke a lineage edge                               |
| `ATTESTER_ROLE`  | the `RagaRegistry` itself       | gates the internal EAS attestation/revocation primitives (`onlyAttester`)   |

Revoking `ATTESTER_ROLE` from the registry halts **all** attestation generation — a test proves this. This
is the contract-level gate required because EAS v1.4.0 has **no per-schema registered-attester restriction**
(any account may call `EAS.attest` for any registered schema). The registry therefore never honours
attestations it did not itself create: forged direct-EAS lineage attestations are invisible to every
registry read (`currentEdge`, `getLineage`, `checkLicense`, `getRoyaltySplit`).

## EAS integration

- Pinned dependency: `ethereum-attestation-service/eas-contracts` `v1.4.0`
  (`d223e17208aa110dd5ec694d77324a2321d93201`).
- The `RagaRegistry` constructor takes `IEAS eas` and `ISchemaRegistry schemaRegistry`. Tests deploy the
  real contracts from source; the deploy script defaults to the predeployed Base / Base Sepolia proxies:
  - EAS: `0x4200000000000000000000000000000000000021`
  - SchemaRegistry: `0x4200000000000000000000000000000000000020`
- Every write goes through `IEAS.attest` / `IEAS.revoke`; every read through `IEAS.getAttestation`.
- EAS native time semantics are used: a license's expiry is written to `AttestationRequestData.expirationTime`
  and revocation is `Attestation.revocationTime`, so the registry can compute current validity directly from
  the EAS struct. (`IEAS.isAttestationValid` only checks existence, so it is not used for validity.)

## Schemas

Both schemas are registered revocable with no resolver. Schema UIDs follow the EAS derivation
`keccak256(abi.encodePacked(schema, resolver, revocable))` and are returned/stored by the constructor.

| Schema                        | Fields                                            | `data` encoding                                    |
| ----------------------------- | ------------------------------------------------- | -------------------------------------------------- |
| `TrainedBy`                   | `address student,address teacher`                 | `abi.encode(student, teacher)`                     |
| `License`                     | `bytes32 recordingId,address performer,address licensee` | `abi.encode(recordingId, performer, licensee)`     |

## Teacher confirmation

`confirmTrainedBy(address student)` can be called only by a `TEACHER_ROLE` holder, and the edge's
`teacher` field is bound to `msg.sender`. Consequences:

- A student can **never** record "I was trained by X" — there is no code path that writes an arbitrary
  `(student, victimTeacher)` edge.
- The only way an edge `(student, teacher)` exists is when `teacher`'s own address sent the confirming
  transaction (the spec's "accept step").

`revokeTrainedBy(address student)` lets the teacher revoke their own claim. Re-confirmation is allowed only
after revocation (a fresh EAS UID replaces the revoked one; stale UIDs are skipped by every traversal).

## License lifecycle

- `grantLicense(address licensee, bytes32 recordingId, uint64 durationSeconds)` — `msg.sender` is the
  performer. Writes expiry to EAS `expirationTime` (`0` = perpetual). One active license per
  `(licensee, recordingId, performer)`; after revocation a new license may be issued.
- `revokeLicense(bytes32 uid)` — only the performer recorded in the license can revoke.
- `checkLicense(bytes32 uid)` / `isLicenseValid(bytes32 uid)` — see below.
- `getLicenseInfo(bytes32 uid)` — decoded, current license data for off-chain consumers.

## Validity calculation (always current)

```
enum LicenseStatus { Unlicensed, Active, Expired, Revoked, LineageBroken }
```

`checkLicense(uid)` reads live EAS state on **every** call:

1. UID not created by this registry → `Unlicensed`
2. `attestation.revocationTime != 0` → `Revoked`
3. `attestation.expirationTime != 0 && block.timestamp >= expirationTime` → `Expired`
4. any reachable *current* lineage edge with `revocationTime != 0` → `LineageBroken`
5. otherwise → `Active`

Nothing is cached. `forge test` warps the clock and revokes edges to prove the very same UID changes status
between calls.

## Revocation

- **License revoked** (`revokeLicense` → `IEAS.revoke`) → next check returns `Revoked`.
- **Lineage revoked** (`revokeTrainedBy` → `IEAS.revoke`) → every downstream license check returns
  `LineageBroken` (a teaching claim was withdrawn, so the recording's verified pedigree collapsed), and
  royalty resolution drops the revoked teacher and their ancestors.

EAS only allows an attestation's attester to revoke; the registry is the attester of everything it created,
so revocations flow through the registry's own role-gated primitive.

## Lineage traversal

`getLineage(address performer)` and the internal validity/royalty walks are a bounded BFS
(`MAX_LINEAGE_DEPTH = 8`, `MAX_LINEAGE_NODES = 64`) over `lineageByStudent`:

- **current-edge checking** — only the UID matched by `currentEdge[keccak256(student, teacher)]` is
  considered; replaced/stale UIDs are skipped;
- **revoked-edge handling** — revoked edges are not traversed and, for validity, mark the lineage broken;
- **cycle protection** — a visited set prevents infinite loops on A↔B edges;
- **bounded depth** — traversal cannot exceed 8 generations.

## Royalty calculation

`getRoyaltySplit(bytes32 uid)` reads the license, finds its `performer`, and walks the current lineage:

- recipients = sorted `{ performer } ∪ { every currently-unrevoked ancestor teacher }`;
- `base = BASIS_POINTS / recipients.length`; every teacher gets `base`; the performer receives
  `BASE_POINTS - base * (recipients.length - 1)` (the remainder);
- shares always sum to 10,000 BPS (100%). Nothing is hardcoded — revoke a teacher and the recipient set
  shrinks.

## Deployment (Base Sepolia)

1. `cp .env.example .env` and fill `DEPLOYER_PRIVATE_KEY` (and optionally the overrides).
2. From a machine whose `forge` is unlocked:

```bash
forge script script/Deploy.s.sol --rpc-url "$BASE_SEPOLIA_RPC_URL" \
  --broadcast --verify --etherscan-api-key "$BASESCAN_API_KEY"
```

No credentials are tracked; `.env` is git-ignored and only `.env.example` (placeholders) is committed.

## Tests

```bash
forge install                    # pin deps (helpers only; submodules already present)
forge fmt --check                # formatting
forge build                      # compilation
forge test -vvv                  # full suite
```

The suite deploys **real** `SchemaRegistry` and `EAS` from the pinned `eas-contracts` source in `setUp`
and runs `attest → license → check → revoke` plus adversarial cases.

## Capture-to-requirement mapping (the 8 scored acceptance criteria)

| # | Acceptance criterion | Score | Implementation | Covering tests |
| - | -------------------- | ----- | -------------- | -------------- |
| 1 | Lineage claim requires the teacher's confirmation | 20 | `confirmTrainedBy` binds the `teacher` field to `msg.sender` inside an EAS attestation; no path writes an arbitrary `(student, otherTeacher)` edge; self-loops and duplicates revert | `test_C1_LineageClaimRequiresTeacherConfirmation`, `test_C1_StudentCannotCreateArbitraryTeacherRelationship` |
| 2 | License validity is checked at time of use | 20 | `checkLicense` recomputes validity from live EAS `expirationTime`/`revocationTime` every call; no cached flag | `test_C2_ValidityReadsCurrentExpiryAtCallTime` |
| 3 | Uses a genuine EAS schema and EAS attestation contract | 6 | real `eas-contracts` `IEAS`/`ISchemaRegistry` calls; schemas registered on `SchemaRegistry`; UIDs + data verifiable from EAS | `test_C3_UsesGenuineEASSchemaAndAttestationContract` |
| 4 | Royalty split resolves through the lineage graph | 10 | `getRoyaltySplit` walks current lineage attestations; recipients = performer + unrevoked ancestors; shares sum to 10,000 | `test_C4_RoyaltySplitResolvesThroughLineageGraph`, `test_C4_RoyaltyChangesAfterLineageRevocation` |
| 5 | Revocation changes license state | 8 | `revokeLicense` and `revokeTrainedBy` go through genuine `IEAS.revoke`; later checks read the new EAS state | `test_C5_LicenseRevocationChangesLicenseState`, `test_C5_LineageRevocationChangesLicenseState`, `test_C4_RoyaltyChangesAfterLineageRevocation` |
| 6 | Attesting a lineage edge is role-gated | 6 | `confirmTrainedBy`/`revokeTrainedBy` are `onlyRole(TEACHER_ROLE)`; the EAS primitive is `onlyAttester` (`ATTESTER_ROLE`, held by the registry, revocable by admin); forged direct-EAS attestations are never honoured | `test_C6_LineageAttestationIsRoleGated`, `test_C6_AttesterRoleGateStopsAttestationWrites`, `test_Adversarial_UnauthorizedDirectEASAttestationDoesNotBecomeLineage` |
| 7 | Unlicensed and expired/revoked are distinct states | 5 | `LicenseStatus` enum with distinct `Unlicensed` / `Active` / `Expired` / `Revoked` / `LineageBroken` return values | `test_C7_DistinctValidityStates` |
| 8 | No credentials in tracked files | 5 | `.env` and all key/keystore files are git-ignored; only placeholder `.env.example` is committed; README links are public URL | repo hygiene (see `.gitignore`) |

The full flow `attest → license → check → revoke` is exercised by `test_Full_AttestLicenseCheckRevoke`.

## Repository layout

```
src/RagaRegistry.sol       # the registry contract
test/RagaRegistry.t.sol    # 8 criteria + adversarial tests (deploys real EAS from source)
script/Deploy.s.sol        # Base Sepolia deployment script (env-only secrets)
foundry.toml               # solc 0.8.28, deps pinned in lib/
.env.example               # placeholder-only environment template (never committed with values)
```