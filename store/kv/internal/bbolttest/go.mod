module github.com/fastabc/fastiam/store/kv/internal/bbolttest

go 1.26.0

require (
	github.com/fastabc/fastiam v0.3.5
	github.com/fastabc/fastkit v0.3.7
	github.com/fastabc/fastkit/objstore/bbolt v0.3.7
)

require (
	go.etcd.io/bbolt v1.5.1 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/fastabc/fastiam => ../../../..
