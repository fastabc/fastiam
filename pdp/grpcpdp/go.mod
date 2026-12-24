module github.com/fastabc/fastiam/pdp/grpcpdp

go 1.25.0

require (
	github.com/fastabc/fastiam v0.0.0
	github.com/fastabc/fastiam/api/gen/authzv1 v0.0.0
	google.golang.org/grpc v1.83.2
)

require (
	github.com/fastabc/fastkit v0.2.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace (
	github.com/fastabc/fastiam => ../..
	github.com/fastabc/fastiam/api/gen/authzv1 => ../../api/gen/authzv1
)
