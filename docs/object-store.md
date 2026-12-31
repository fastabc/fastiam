# Run FastIAM on a FastKit object store

Use this adapter when your host already owns a FastKit memory, file, bbolt, or etcd
object store and does not need a SQL driver. The FastIAM root imports only
FastKit's root module. The host chooses and opens its backend; optional bbolt,
etcd, encryption and its keys belong to the host. `ObjectStoreBackend` uses
`objstore.Range{KeysOnly: true}` when validating unchanged cached state, avoiding
payload copies and decryption on cache hits. The internal conformance module
`store/kv/internal/bbolttest` verifies `storetest.Run`, `coordtest.Run`,
`KeysOnly`, and `WatchFrom` against `fastkit/objstore/bbolt v0.4.0`.

```go
// objects is an already-open objstore.Store, owned by the host.
backend, err := kv.NewObjectStoreBackend(objects, kv.ObjectStoreConfig{
    Scope: "system", // physical namespace, not an IAM realm or an ACL
})
if err != nil { return err }
defer backend.Close()
iamStore, err := kv.Open(backend, kv.WithPrefix("iam/"))
if err != nil { return err }
defer iamStore.Close()
// Supply iamStore to fastiam.NewSingleRealm or the multi-realm runtime.
```

* **Keep three coordinates stable:** object scope, kind (default
  `iam.KVEntry`), and KV name prefix (default `iam/`). The FastMesh host's IAM
  store uses `system / iam.KVEntry / iam/`. There is **no default scope**;
  `_system` and `system` refer to different physical records. Before
  changing a host binding, read back a known account, its policy revision
  and a revoked credential/session. Do not bootstrap another directory of
  identities on a namespace mismatch. An encryption policy's AAD scope is
  separate from both this storage namespace and IAM authorization scopes.
* **Read from authority.** The backend uses one consistent View for List
  and one Apply for a checked batch, including read-only assertions. A
  transient or compacted watch is a notification gap: reread authoritative
  state, then resubscribe. A watch event is not an authorization decision.
  Oversized transactions are rejected atomically, not split. For a driver
  error indicating an uncertain commit, reread authority before retrying.
* **Strict transaction isolation.** Every non-empty IAM mutation checks and
  advances the shared namespace transaction generation in the same atomic
  batch as the record changes. This includes ordinary and policy mutations,
  so independent stores cannot commit two transactions based on the same
  outdated view. Policy revision remains separate. An optimistic conflict
  is returned to the host; the Store does not automatically replay callbacks.
  Read-only and unchanged transactions do not advance the generation; a
  `WithPolicyTx` revision increment is itself a mutation. The first
  actual write initializes it atomically for an existing or fresh namespace,
  and one additional metadata key participates in the backend transaction budget.
  The generation is a positive signed 64-bit big-endian counter stored in
  `meta/transaction_epoch`; its exact backend revision is the CAS precondition.
  Malformed generation state rejects snapshots and writes; exhaustion allows
  reads but rejects further mutation. Direct record reads remain authoritative.
  Best-effort session activity may drop a definite conflict; immutable audit
  and login appends retry bounded, definite CAS conflicts only (not duplicates,
  fence loss or uncertain I/O). Direct out-of-band changes to IAM-owned keys
  are not supported.
  Hosts composing IAM changes with other domain changes in one atomic
  transaction may use `kv.ObjectChanges`; pass the validated `iamStore.Prefix()`
  (the prefix comparison is literal), preserve the expected revisions and
  count the entire combined host write set against the backend limit. This
  helper does not submit or fence the transaction.
  Upgrade all writers together: stop older SDK writers before enabling current
  writers against an existing namespace. Older writers do not participate in
  the generation protocol. Back up the namespace first and validate the
  authoritative records before resuming; do not mix old and new writers.
* **Lifecycle.** Stop new requests and cancel caller-owned revision watches.
  `Runtime.Close` stops revision sync and calls `Store.Close`. If startup
  failed or you use KV directly, close the KV store yourself. Close the
  coordinator and backend adapter before closing the host's object store.
  Both borrow that store.
* **HA is separate.** A shared durable object store alone does **not** share
  one-time Step-Up challenges or other ephemeral coordination between
  replicas. For shared object-store HA deployments without an external Redis
  cluster, use `coord/objstorecoord.New(objects, objstorecoord.Config{Scope: "_iam_coord"})`
  (borrowing the host store with an explicit dedicated scope) to supply atomic
  single-use `EphemeralStore`, CAS `Limiter`, and watch-backed
  `RevisionBroadcaster` to `fastiam.SingleRealmConfig` / `MultiRealmConfig`.
  Alternatively, inject another supported atomic coordination service such as
  `coord/redis`, or keep these operations on one authority and require a new
  challenge after failover. One node with a file store is not a cross-host HA setup.

### Shared coordination

Use the same dedicated coordination scope on every replica. Attach the
three ports before constructing the runtime. In this example `cfg` is the
host's existing `fastiam.SingleRealmConfig` or `fastiam.MultiRealmConfig`.

```go
shared, err := objstorecoord.New(objects, objstorecoord.Config{Scope: "_iam_coord"})
if err != nil { return err }
defer shared.Close()
cfg.Ephemeral = shared.Ephemeral()
cfg.Limiter = shared.Limiter()
cfg.RevisionBroadcaster = shared.Revisions()
```

The runtime subscribes to revision notifications. The host publishes a
committed revision with `shared.PublishRevision(ctx, coord.PolicyRevision, rev)`
when using the default channel. A failed notification does not undo a
committed write. Reconcile against the authoritative revision before retrying.

Schedule `shared.PruneExpired(ctx, limit)` to remove expired, unconsumed
challenges and limiter buckets. Expiration is checked during use even if
pruning runs later. The limit bounds deletions per invocation, not the
number of records read. A non-positive limit defaults to 256 deletions.
