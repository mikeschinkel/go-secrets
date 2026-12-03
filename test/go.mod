module github.com/mikeschinkel/go-secrets/test

go 1.27.0

require (
	github.com/mikeschinkel/go-dt v0.8.0
	github.com/mikeschinkel/go-secrets v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/mikeschinkel/go-secrets => ..
