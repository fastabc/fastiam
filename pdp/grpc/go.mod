module github.com/fastabc/fastiam/pdp/grpc

go 1.25.0

require (
	github.com/fastabc/fastiam v0.0.0
	github.com/fastabc/fastiam/sdk/pdpclient v0.0.0
	google.golang.org/grpc v1.83.2
)

require (
	github.com/fastabc/fastkit v0.1.0-alpha.1 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace (
	github.com/fastabc/fastiam => ../..
	github.com/fastabc/fastiam/sdk/pdpclient => ../../sdk/pdpclient
)
