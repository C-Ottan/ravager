# RAVAGER build -------------------------------------------------------------
# The binary is pure Go with no cgo, so the same source builds for Linux from
# any host. `make linux` is what a VPS deploy uses.

BINARY  := ravager
PKG     := .
LDFLAGS := -s -w

.PHONY: all build linux windows arm64 run clean test vet

all: build

# Native build for whatever machine you are on.
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

# Static Linux amd64 binary. CGO off makes it a single self-contained file
# that runs on any glibc or musl distro with no runtime installed.
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-amd64 $(PKG)

arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-arm64 $(PKG)

windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY).exe $(PKG)

run:
	go run $(PKG) -proxy-addr :8080 -dash-addr :8081

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY) $(BINARY).exe $(BINARY)-linux-amd64 $(BINARY)-linux-arm64
