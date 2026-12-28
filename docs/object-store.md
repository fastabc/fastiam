# Run FastIAM on a FastKit object store

Use this adapter when your host already owns a FastKit memory, file, or etcd
object store and does not need a SQL driver. The FastIAM root imports only
FastKit's root module. The host chooses and opens its backend; optional etcd,
encryption and its keys belong to the host.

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
* **Lifecycle.** Cancel users of the store, stop the IAM runtime, close the
  KV store and adapter, then close the underlying object store. The adapter
  cancels its watches but does not close the host store.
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
