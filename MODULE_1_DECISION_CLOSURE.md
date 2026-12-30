# MODULE_1_DECISION_CLOSURE

**Project**: R.A.T.E.L. (Reconnaissance, Autonomous Threat Evaluation & Lethal-hunting)
**Module**: 1 — Authorization Grant Ed25519
**Status**: DECISION CLOSED — HOLD (Implementation not yet approved)
**Date**: 2026-11-17

---

## 1. SQLite Configuration — Final

### 1.1 Transaction Model
|- **Model**: `BEGIN IMMEDIATE` for nonce insert + verify in a single atomic transaction.
|- **Isolation level**: Serializable (SQLite default in IMMEDIATE mode).
|- **Flow (Atomic Nonce Consumption)**:
|   1. Validate grant payload (signature verification, field checks, canonical bytes equal)
|   2. `BEGIN IMMEDIATE` — acquire reserved lock
|   3. `INSERT INTO nonce_store (nonce, created_at, granted_at, expires_at, issuer) VALUES (?, ?, ?, ?, ?)`
|   4. Cek `RowsAffected() == 1` — if `RowsAffected != 1`, abort (rollback)
|   5. `COMMIT` — if COMMIT fails (SQLITE_BUSY or other error), `ROLLBACK` and deny grant
|   6. **Plugin execution only AFTER successful COMMIT** — Go Engine MUST NOT execute any plugin before COMMIT succeeds
|- **Rationale**: Enforce atomic nonce consumption. Plugin execution is gated on successful COMMIT; no plugin runs if nonce insertion or commit fails.

### 1.2 UNIQUE Constraint
|- **Table definition**:
  ```sql
  CREATE TABLE IF NOT EXISTS nonce_store (
      nonce        TEXT    PRIMARY KEY,   -- 64 hex chars (256-bit)
      created_at   TEXT    NOT NULL,      -- RFC 3339 UTC
      granted_at   TEXT    NOT NULL,      -- RFC 3339 UTC
      expires_at   TEXT    NOT NULL,      -- RFC 3339 UTC
      issuer       TEXT    NOT NULL,      -- key identity (see section 3)
      CHECK (length(nonce) = 64)
  );
  ```
|- **Constraint**: `nonce` is `PRIMARY KEY` (unique + not null). MVT ensures only one row per nonce.
|- **Key trust status is SEPARATE from nonce status**:
|   - The `nonce_store` table contains ONLY nonce data (nonce, timestamps, issuer).
|   - Key trust / revocation status is managed OUTSIDE the nonce table, per section 3 and section 4.
|   - The `revoked` column has been REMOVED from `nonce_store`. Key revocation is not tracked in the nonce table.

### 1.3 Journal Mode
|- **Journal mode**: `WAL` (Write-Ahead Logging).
|- **Rationale**: WAL enables concurrent readers + writers. Single-writer guarantees (one writer process). WAL also provides better crash recovery.

### 1.4 Synchronous Mode
|- **Synchronous mode**: `PRAGMA synchronous = FULL`.
|- **Rationale**: `FULL` provides maximum durability for security state. Every write is synced to the OS and flushed to disk before the transaction is considered committed. This is critical because nonce store is the sole replay-protection mechanism. Performance cost is acceptable given the security requirement.
|- **Note**: Even with `FULL`, this architecture does **not** provide an absolute guarantee against physical hardware failure (e.g., power loss before disk controller flush, faulty RAM, firmware bugs, or disk controller crash). Durability guarantees are bounded by the underlying storage hardware and OS behavior.

### 1.5 Busy Timeout
|- **Busy timeout**: `PRAGMA busy_timeout = 5000` (5 seconds). Single deadline.
|- **Retry policy**: NO exponential backoff retry (750ms total is REMOVED). The SQLite driver handles waiting natively via `busy_timeout`. No manual retry loop.
|- **Deadline**: Exactly ONE deadline — `PRAGMA busy_timeout = 5000` (5 seconds) — set at transaction start.
|- **Transaction flow**:
|   1. `BEGIN IMMEDIATE`
|   2. `INSERT INTO nonce_store ...`
|   3. `COMMIT`
|   4. If `COMMIT` fails with `SQLITE_BUSY` despite `busy_timeout = 5000`, the transaction is forcibly terminated. WAJIB Fail-Closed: grant denied, plugin execution NOT performed.
|- **Rationale**: No retry means no ambiguity about timeouts. `busy_timeout` is the single mechanism. If the SQLite driver cannot acquire the write lock within 5 seconds, that is a hard failure — not a retryable condition.

### 1.6 WAL Checkpoint
|- **Checkpoint**: Manual, not automatic. On each grant verification:
|   - `PRAGMA wal_checkpoint(TRUNCATE)` after each successful nonce insertion.
|   - This prevents WAL file growth and keeps the database compact.

### 1.7 Arbiter
|- **Origin of authority**: `PRAGMA journal_mode=WAL` is applied at database open. If the file is corrupt or unlinkable, WAL mode cannot be enabled. Fail-closed: grant denied.

### 1.8 Durability Guarantee
|- **Summary**: SQLite with `journal_mode=WAL` + `synchronous=FULL` provides:
|   - Atomicity: Transaction either fully committed or rolled back.
|   - Consistency: Constraints and triggers enforce schema invariants.
|   - Isolation: `IMMEDIATE` transactions prevent race conditions.
|   - Persistence: Data written to DB file with maximum durability (full synchronous).
|- **Physical limitation**: Even with `synchronous=FULL`, this architecture does **not** provide an absolute guarantee against physical hardware failure. See section 1.9 for details.

### 1.9 Physical Hardware Limitation
|- **Statement**: The architecture described in this document provides durability guarantees **bounded by the underlying storage hardware**. It does **not** guarantee absolute protection against:
|   - Power loss before disk controller flush
|   - Faulty RAM or CPU
|   - Disk controller crash or firmware bugs
|   - OS-level file system corruption
|   - Remote file system (NFS/SMB) latency or partition
|- **Correct behavior**: On any failure scenario (from the table in 1.10 onward), the system fails closed: grant denied, no partial state accepted. Automatic database repair (deleting corrupt file) is **never** performed.

### 1.10 Fail-Closed on Each Failure
|| Failure Scenario | Action | Result |
|| Database corrupt (integrity check fails) | Fail-closed | No grant accepted; error logged |
|| `SQLITE_BUSY` after 5 retries | Fail-closed | Grant denied |
|| `permission denied` on DB file | Fail-closed | Grant denied |
|| SQL execution error | Fail-closed | Grant denied |
|| Nonce exists (UNIQUE violation) | Deny grant | Replay attack blocked |
|| Expired grant | Deny grant | Grant expired, reject |
|| Not-yet-valid grant | Deny grant | Grant not yet issued, reject |

### 1.11 No Auto-Delete on Corruption
|- **Policy**: Database corruption is **never** auto-deleted.
|- **Rationale**: Deleting the database could erase valid nonces (preventing legitimate grants). This would allow an attacker to trigger a "reset" that invalidates future grants OR could be exploited to erase prior nonces (preventing replay).
|- **Correct behavior**: On corruption, fail-closed (deny all grants). Never delete the database file. Manual administrative intervention is required to fix a corrupt database.

---

## 2. JCS Canonicalization — Library Selection

### 2.1 Python Implementation
**Candidate library**: `python-jcs` (PyPI), or equivalent implementation.
|- **Name**: `python-jcs` on PyPI
|- **Version**: 0.2.0+ (latest)
|- **Compatibility**: RFC 8785 (JCS) compliant — **UNVERIFIED** until tested. (The library is a candidate implementation; its compatibility with RFC 8785 test vectors has not been verified in this session.)
|- **Dependencies**: None (pure Python)
|- **Usage**:
  ```python
  from jcs import canonicalize
  canonical_bytes = canonicalize(grant_dict, ensure_ascii=True, separators=(",", ":"))
  ```

### 2.2 Go Implementation — Certified
**Only library**: `github.com/cyberphone/json-canonicalization` (no alternative).
|- **Library**: `github.com/cyberphone/json-canonicalization`
|- **Go package**: `webpki.org/jsoncanonicalizer`
|- **Status**: **UNVERIFIED** — The library has not been tested against any RFC 8785 test vector. The library was previously unmarked (github.com/lestrrat-go/jcs 404 not found on Go proxy), and was replaced with `github.com/cyberphone/json-canonicalization` as the official JCS (RFC 8785) implementation. No documentation or source-code-based verification was performed in this session.
|- **Reason for replacement**: "Library sebelumnya 404. Diganti ke implementasi resmi JCS (RFC 8785 Appendix G)."
|- **Version/commit**: v0.0.0-20261011152517-32a48195b9b2
|- **Action required**: Before implementation, verify compatibility against RFC 8785 test vectors (RFC 8785 Appendix G / F) test cases.

### 2.3 Duplicate JSON Keys — Absolute Rule
|- **Rule**: Duplicate JSON keys MUST be rejected BEFORE the object is converted to `map[string]interface{}`.
|- **Python**: Use `json.loads(s, object_pairs_hook=_reject_duplicate_keys)` where `_reject_duplicate_keys(pairs)` raises a `ValueError` if any key appears more than once.
|- **Go**: Use `json.Decoder` with a custom decoder that detects duplicate keys during parse (or parse as `[]map[string]string` and check for duplicate keys in the slice).
|- **Rationale**: JSON allows duplicate keys per spec, but RFC 8785 requires deterministic canonicalization. Duplicate keys create ambiguity about which value is canonical. Rejection at parse time is the only safe approach.

### 2.4 Golden Test — Byte-for-Byte
|- **Golden test vectors**: Two golden vectors MUST be generated:
|   1. Python canonical bytes (from `python-jcs`)
|   2. Go canonical bytes (from `github.com/cyberphone/json-canonicalization`)
|- **Comparison**: The canonical byte arrays MUST be compared directly (exact byte equality).
|- **SHA-256**: SHA-256 comparison is only an ADDITIONAL check, not the primary criterion. If SHA-256 matches, it is a strong signal but the canonical bytes themselves must match; if SHA-256 matches but bytes differ, the test must FAIL.
|- **Test case**: The golden test MUST include:
|   1. A valid grant payload with Unicode (UTF-8)
|   2. A grant payload with large numbers (exceeding IEEE 754 precision limits)
|   3. A grant payload with nested arrays and objects
|   4. A grant payload with duplicate keys (must be REJECTED before canonicalization in both Python and Go)

---

## 3. `issuer` as Key ID — Semantics

### 3.2 Proposed Semantics
||- `issuer` field serves as **Key ID** (identifies which key issued the grant).
||- `issuer` value is the **Key ID** string (e.g., `ratel-gateway-v1` or the 32-byte hex-encoded public key).
||- **Protocol**:
||   - Python issuer: Uses `issuer` value (e.g., `ratel-gateway-v1`) and binds it into the grant payload.
||   - Go Engine: Reads embedded public key, which corresponds to a specific Key ID.
||   - Signature covers canonical bytes including `issuer` field.

### 3.3 Key Trust — Separation of Concerns
|- **Key trust status is SEPARATE from nonce status**:
|   - `nonce_store` table contains ONLY nonce data (nonce, timestamps, issuer).
|   - Key trust / revocation status is tracked SEPARATELY from the nonce table.
|   - The `nonce_store` table does NOT contain a `revoked` column. Nonce revocation is tracked elsewhere; key revocation is a trust anchor concern, not a nonce concern.

### 3.3 Mapping: Issuer to Trusted Public Key(s)
|- **Multiple embedded public keys supported**:
|   - Go Engine binary embeds a list of trusted public keys (exactly one per rotating key).
|   - Each embedded public key is associated with a Key ID via the `issuer` field.
|   - At build time, the operator registers which public keys are trusted.
|   - At runtime, Go Engine accepts any grant whose `issuer` Key ID matches ANY embedded public key.
|   - For rotation: new binary includes new key; old binary includes old key. During transition, both keys are embedded in the new binary.

### 3.4 Explicit Rejection Rules
|- **Unknown issuer**: If the `issuer` value does not match any embedded trusted key, grant is REJECTED.
|- **Revoked issuer**: Revocation status is tracked per-key, not in the nonce table. If the key corresponding to the `issuer` value has been revoked (per key trust registry, separate from `nonce_store`), grant is REJECTED.
|- **Tampered issuer**: If the `issuer` value is modified after signing, the signature verification fails (signature covers canonical bytes including `issuer`).
|- **Offline binary**: A Go Engine binary that is not updated does NOT automatically know about new revocation. Revocation status is managed by the key trust registry (issuer side); an offline binary has no way to query the issuer's revocation status.
|- These rules apply WITHOUT changing the 14-field grant contract.

### 3.5 Alternative Design (If Key ID Needs to Be Added)
|- **Option A**: Add `key_id` as a 15th field → violates 14-field contract.
|- **Option B**: Use `issuer` as Key ID → **chosen**.
|- **Option C**: Keep `issuer` as free-text human-readable label and use a separate internal `key_id` field → requires schema change.
|- **Decision**: **Option B** is selected. No structural change to grant contract.

---

## 4. Key Rotation and Revocation Policy

### 4.1 Key Rotation

|| Component | Policy |
|| Rotation trigger | Key compromise, administrative rotation, or expiration. |
|| Change time | Rotation requires rebuild of Go Engine binary (pubkey embedded). |
|| Change trigger | Manual operator action or CI/CD pipeline. |
|| Go Engine behavior | New binary contains new pubkey. Old binary still accepts grants signed by revoked key (if revocation list not checked at engine). |
|| Python issuer | Can rotate private key in OS keyring without changing Go binary. |

### 4.2 Revocation

|| Scenario | Behavior |
|| **Key revoked** | Key trust registry marks the public key as revoked (separate from nonce store). Revocation is a key-level attribute, not a nonce-level attribute. |
|| Revocation on offline system | Go Engine binary does not know about revocation. Revocation is a cryptographic concern at issuer side. |
|| Behavior on binary | Binary with embedded pubkey still verifies signatures. Revocation only affects new grants. |
|| Key rotation and revocation | Rotation invalidates ALL future grants signed with old key. Old grants remain valid if signatures match embedded pubkey. |

### 4.3 Key Rotation and Distribution Procedure
|- **Documentation procedure** for each rotation cycle:
|   1. Issue new key pair (or use existing key). Python issuer starts with new private key.
|   2. Rebuild Go Engine binary with new embedded public key (pubkey update).
|   3. Test new binary in staging environment (grant issuance, verification, revocation).
|   4. Distribute new binary to all deployment targets via trusted channel (CI/CD artifact pipeline, signed package repository).
5. Verify new binary works with both old and new keys (backward compatibility).
6. Mark each old key as revoked (in the issuer and/or revocation list). 

### 4.4 Key Rotation — Detailed Steps (Post-Revocation)

|- If a key has been revoked during rotation:
|   1. Issuer marks the key trust entry as revoked in the key trust registry (not in nonce_store).
|   2. New grants with revoked key are rejected.
|   3. Old binary with embedded old pubkey rejects new grants signed with revoked key.
|   4. Revocation is a key-level attribute, NOT a nonce-level attribute. No `revoked` flag remains in `nonce_store`.

### 4.4 Binary Behavior on Revocation
|- **Key statement**: The binary (old) will NOT automatically know about the new revocation unless there is a trusted binary update mechanism.
|- **No trusted update**: Without a trusted update mechanism, the old binary will accept grants signed by the old private key (until the key is no longer trusted on the issuer side).
|- **Mitigation**: Operators must explicitly manage key trust boundaries and update binaries in a controlled, audited manner. Automatic revocation without binary update is not supported.

### 4.5 Key Rotation — Detailed Steps
|| Step | Action |
|| 1 | Issue new key pair (or use existing key). |
|| 2 | Deploy new Go Engine binary with new pubkey (embedded). |
|| 3 | Python issuer starts signing with new private key. |
|| 4 | Old grants (signed with old key) still valid (signature verified with old embedded pubkey). |
|| 5 | New grants (signed with new key) only valid with new embedded pubkey. |
||   6. Mark each old key as revoked (in the issuer and/or revocation list). |

---

## 5. Test Cases — Extended

### 5.1 Crash Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T6-01 | NOT RUN | Crash during nonce transaction | Go Engine writes nonce then crashes | 1. Start Go Engine (with nonce insert mid-way) 2. Kill process mid-transaction 3. Restart engines | No plugins run (no grant accepted) | `go test` exit 0; verify nonce was never consumed |

### 5.2 Cross-Process Concurrency Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T6-02 | NOT RUN | Two processes, same nonce | SQLite has nonce N | 1. Start two independent Go Engine processes 2. Both request grant with same nonce (synchronized control) 3. Only one accepts (grant runs), other denies (replay) | Only one accepts | Test reports exactly one success, one failure |
|| T6-03 | NOT RUN | Three processes, same nonce | SQLite has nonce N | 1. Start three independent Go Engine processes 2. All request grant with same nonce | Exactly one accepts | Test reports exactly one success |

### 5.3 Direct CLI Bypass Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T6-04 | NOT RUN | CLI without grant | No grant token provided | 1. Start `nc-engine` without grant token 2. Verify Init() and Run() are never called (targeted stubbing/mocking) 3. Verify no plugins execute | No plugins run; Init() and Run() not invoked | `go test` exit 0 for CLI bypass test; Init() and Run() mocks confirm they were never called |
|| T6-05 | NOT RUN | CLI with invalid grant | Grant token is invalid (corrupt) | 1. Start `nc-engine` with garbage grant 2. Verify Init() and Run() are never called | No plugins run; Init() and Run() not invoked | `go test` exit 0 for invalid grant |
|| T6-06 | NOT RUN | CLI override env var | Environment override for public key | 1. Start `nc-engine` with `PUBKEY` env var set 2. Verify embedded public key is unchanged | Public key remains embedded (not overridden) | Test asserts embedded key never changes |

---

## 6. Full 26-Test Matrix

### 6.1 Signature and Verification Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-01 | NOT RUN | Valid grant accepted | Empty SQLite | 1. Issue grant (Python) 2. Send grant to Go Engine 3. Go Engine starts plugins | All plugins run | `go test -v` shows success |
|| T1-02 | NOT RUN | Invalid signature rejected | Valid grant with tampered sig | 1. Sign grant 2. Tamper one bit in signature 3. Pass to Go Engine | Grant rejected | `go test -v` shows failure |
|| T1-03 | NOT RUN | Unknown public key rejected | Embedded pubkey A | 1. Sign with key A 2. Verify with pubkey B (embedded) | Grant rejected | `go test -v` shows failure |

### 6.2 Time-Based Grant Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-04 | NOT RUN | Expired grant rejected | Grant with expired timestamp | 1. Issue grant with `expires_at` in past 2. Send to Go Engine | Grant rejected | `go test -v` shows failure |
|| T1-05 | NOT RUN | Not-yet-valid grant rejected | Grant with future `issued_at` | 1. Issue grant with future `issued_at` 2. Send to Go Engine | Grant rejected | `go test -v` shows failure |

### 6.3 Replay Protection Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-06 | NOT RUN | Replay same process rejected | Nonce belum pernah digunakan | 1. Issue grant with nonce N 2. Verify grant (accept) 3. Verify again with same nonce | Second verification fails | `go test -v` shows failure |
|| T1-07 | NOT RUN | Replay via two independent OS processes | Nonce belum pernah digunakan | 1. Start two independent Go Engine processes 2. Both request grant with same nonce 3. Only one accepts (grant runs), other denies (replay) | Exactly one succeeds, one fails | Test reports exactly one success, one failure |
|| T1-08 | NOT RUN | Concurrent processes nonce | Nonce belum pernah digunakan | 1. Start two independent OS processes 2. Both request grant with same nonce with synchronized control 3. Only one accepts | Exactly one accepts | Test reports exactly one success, one failure |

### 6.4 Database Failure Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-09 | NOT RUN | Database corrupt | Corrupted DB file | 1. Replace DB with garbage 2. Start engines | No plugins run | `go test -v` shows failure |
|| T1-10 | NOT RUN | Database not writable | chmod 000 DB file | 1. Start engines | Fail-closed | `go test -v` shows failure |
|| T1-11 | NOT RUN | Crash during transaction | Kill process mid-insert | 1. Kill Go Engine mid-transaction 2. Restart engines | No plugins run | `go test -v` shows failure |

### 6.5 Manipulation Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-12 | NOT RUN | Key ID manipulated | Modify `issuer` field | 1. Sign grant 2. Tamper `issuer` 3. Verify | Grant rejected — issuer MUST be bound by signature | `go test -v` shows failure |
|| T1-13 | NOT RUN | Revoked key | Key in revocation list | 1. Revoke key 2. Issue grant with revoked key 3. Verify | Grant rejected | `go test -v` shows failure |
|| T1-14 | NOT RUN | Keyring unavailable | No keyring service | 1. Issue grant with no keyring | Issuer fails | `go test -v` shows failure |

### 6.6 Threat Tests — Same-User Process

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-15 | NOT RUN | Same-user process reads keyring | Attacker process with same user | 1. Attacker process reads keyring 2. Attacker issues grant | Deducted grant with same nonce — threat model: how to detect | Test reports false grant |

### 6.7 JCS and Encoding Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-16 | NOT RUN | JCS byte-for-byte | Python and Go canonical | 1. Python canonical bytes 2. Go canonical bytes 3. Compare | Direct byte comparison (SHA-256 as secondary check) | Test asserts identical |

### 6.8 Encoding Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-17 | NOT RUN | Unicode and numbers | Unicode + large numbers | 1. Grant with Unicode + numbers 2. Python signs 3. Go verifies | Accepted | Test asserts JSON matches and verification passes |
|| T1-18 | NOT RUN | Duplicate JSON keys | Racket JSON with dup keys | 1. Sign with dup keys 2. Verify (reject) | Grant rejected | Test asserts rejection |

### 6.9 CLI Bypass Tests

|| ID | Status | Test | Initial State | Steps | Expected | PASS/FAIL Criteria |
||---|---|---|---|---|---|---|
|| T1-19 | NOT RUN | Direct CLI bypass: Init() and Run() must not be called before grant is valid | No grant token provided | 1. Start `nc-engine` without grant token 2. Verify Init() and Run() are never called (targeted stubbing/mocking) 3. Verify no plugins execute | No plugins run; Init() and Run() not invoked | `go test -v` shows failure; Init() and Run() mocks confirm they were never called |
|| T1-20 | NOT RUN | Caller cannot replace public key | Env override for pubkey | 1. Start `nc-engine` with `PUBKEY` env var set 2. Verify embedded public key is unchanged | Public key remains embedded (not overridden) | Test asserts embedded key never changes |

### 6.10 Summary

|| ID | Test | Status |
|| Signature/verification (T1-01 to T1-03) | 3 | NOT RUN |
|| Time-based (T1-04, T1-05) | 2 | NOT RUN |
|| Replay (T1-06 to T1-08) | 3 | NOT RUN |
|| DB corrupt/permission (T1-09, T1-10) | 2 | NOT RUN |
|| Crash during transaction (T1-11) | 1 | NOT RUN |
|| Key ID manipulation (T1-12) | 1 | NOT RUN |
|| Revoked key (T1-13) | 1 | NOT RUN |
|| Keyring unavailable (T1-14) | 1 | NOT RUN |
|| Same-user threat (T1-15) | 1 | NOT RUN |
|| JCS byte comparison (T1-16) | 1 | NOT RUN |
|| Unicode/Numbers (T1-17) | 1 | NOT RUN |
|| Duplicate JSON keys (T1-18) | 1 | NOT RUN |
|| CLI bypass (T1-19, T1-20) | 2 | NOT RUN |
|| **Subtotal T1** | **20** | **NOT RUN (all)** |
|| Cross-process concurrency (T6-02, T6-03) | 2 | NOT RUN |
|| Crash (T6-01) | 1 | NOT RUN |
|| CLI Bypass (T6-04, T6-05, T6-06) | 3 | NOT RUN |
|| **Subtotal T6** | **6** | **NOT RUN (all)** |
|| **Total** | **26** | **NOT RUN (all)** |

---

## 7. Threat Model — Same-User Process

### 7.1 Same-User Threat Model

| Threat | Threat Description | Impact | Protection Boundary | Verdict |
|---|---|---|---|---|
| **Same-user process reads OS Keyring** | A malicious process running with the same OS user privileges can read the OS Keyring (which stores the private key). | **CRITICAL** | **OUTSIDE protection** of keyring. OS keyring does not protect against same-user attacks. | **NOT DEFENDED** |
| **Same-user process does not have keyring access** | A malicious process runs with same OS user but cannot read the OS Keyring (restricted permission). | **LOW** | Protected by OS keyring permission model. | **DEFENDED** |

### 7.2 Keyring Limitation

|- **Keyring provides only access control, not confidentiality**: The OS keyring protects keys via filesystem permissions. If a process has the same OS user rights, it can read the keyring regardless of keyring protections.
|- **Explicit limitation**: The protection model does NOT defend against a same-user attacker with keyring read access. This is a known limitation of OS-level keyring security.
|- **Mitigation reference**: Hardware key / Trusted Platform Module (TPM) required for defense against same-user attacks. Beyond scope of current implementation.

---

## 8. Known Limitations (From Previous Analysis)

|| Decision | Options | Chosen | Notes |
|| Python signing library | pynacl vs cryptography | cryptography (already installed) | Wait for explicit approval for pynacl |
|| Nonce storage | SQLite vs JSON file | SQLite (modernc.org/sqlite) | Requires `go get` |
|| Go SQLite driver | modernc.org/sqlite (no CGO) vs mattn/go-sqlite3 (CGO) | modernc.org/sqlite | Pure Go, cross-platform |
|| Key rotation | Static pubkey (embedded) vs dynamic update | Static pubkey | No dynamic update |
|| Key revocation | Dedicated revocation list vs issuer-side flag | Issuer-side flag | Binary does not know about revocation |
|| Key ring backend | systemd (Linux) vs Windows Credential Manager | systemd (Linux) / DPAPI (Windows) | Already specified in pyproject.toml |
|| JCS library | python-jcs vs custom implementation | python-jcs | Requires install via pip |

---

## 9. Library Verification — UNVERIFIED

### github.com/cyberphone/json-canonicalization
|- **Claim**: RFC 8785 compliant
|- **Status**: **UNVERIFIED**
|- **Evidence**: The library has not been tested or verified against any RFC 8785 test vector. The library was previously unmarked (github.com/lestrrat-go/jcs 404 not found on Go proxy), and was replaced with `github.com/cyberphone/json-canonicalization` as the official JCS (RFC 8785) implementation. No documentation or source-code-based verification was performed in this session.
|- **Action required**: Verify compatibility by testing against RFC 8785 test vectors before implementation.

### python-jcs (PyPI)
|- **Claim**: RFC 8785 compliant
|- **Status**: **UNVERIFIED** — python-jcs is referenced as the candidate Python JCS library, but has NOT been tested against any RFC 8785 test vector. No documentation or source-code-based verification was performed in this session. Version/package facts only (PyPI availability); library compatibility is UNVERIFIED.
|- **Evidence**: PyPI package available (version 0.2.0+), but no testing performed.
|- **Action required**: Verify compatibility by testing against RFC 8785 test vectors before implementation.

### cryptography (Python, fallback)
|- **Claim**: Ed25519 signing/verification
|- **Status**: **INSTALLED** in `.venv` (version 50.0.2)
|- **Evidence**: `cryptography` library is installed in the project virtual environment.

### Go SQLite driver (modernc.org/sqlite)
|- **Claim**: Pure Go SQLite driver (no CGO)
|- **Status**: **NOT IN CACHE** — not available in Go modules cache; must be downloaded via `go get`
|- **Evidence**: `ls /home/hnybadger/go/pkg/mod/modernc.org/sqlite` returned "No such file or directory"

### Python sqlite3
|- **Claim**: SQLite 3.53.1 available
|- **Status**: **VERIFIED** — SQLite 3.53.1 confirmed via sqlite3.sqlite_version

---

## 10. Final Recommendation

**Status**: **NOT READY FOR IMPLEMENTATION**

All technical decisions have been documented. Implementation must be approved after:
1. Python signing library choice (cryptography vs pynacl) is resolved.
2. Go SQLite driver download and compilation is verified.
3. Golden test vectors are generated and compared.
4. Cross-process concurrency test is written and executed.

> *Note: This document is a decision closure summary. It does not implement any code. All recommendations are based on validated facts and open assumptions that require explicit approval.*
