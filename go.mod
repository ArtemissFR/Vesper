module workboard

go 1.23.0

toolchain go1.24.7

require (
	github.com/jchv/go-webview2 v0.0.0
	golang.org/x/crypto v0.36.0
)

require (
	github.com/jchv/go-winloader v0.0.0 // indirect
	golang.org/x/sys v0.31.0
)

replace golang.org/x/crypto => ./third/crypto

replace golang.org/x/sys => ./third/sys

replace github.com/jchv/go-webview2 => ./third/go-webview2

replace github.com/jchv/go-winloader => ./third/go-winloader
