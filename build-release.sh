#!/bin/sh
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local CGO_ENABLED=0
GO=${GO:-go}
mkdir -p dist
"$GO" test ./...
GOOS=linux GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o dist/PoolPilot-linux-x64 .
GOOS=windows GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o dist/PoolPilot.exe .
cp dist/PoolPilot.exe installer/payload.exe
cp LICENSE README.md THIRD-PARTY-NOTICES.txt GO-LICENSE.txt installer/
GOOS=windows GOARCH=amd64 "$GO" build -buildvcs=false -trimpath -ldflags='-s -w -buildid= -H windowsgui' -o dist/VargaTech-PoolPilot-0.1.0-Windows-x64-Setup.exe ./installer
