// Package api holds the oapi-codegen models and client for the public
// protocol. It is internal: callers use the strict wrapper in package client.
package api

//go:generate go tool oapi-codegen -config codegen.yaml ../../../protocol/openapi.yaml
