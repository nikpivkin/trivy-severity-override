
build:
	GOOS=wasip1 GOARCH=wasm go build -o severity-overrider.wasm \
		-buildmode=c-shared \
		-ldflags='-w -s' main.go
