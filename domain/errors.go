// Package domain defines zero-dependency core domain primitives,
// sentinel errors, identifier validators, request metadata, and pagination aliases.
package domain

import "errors"

// Base sentinel errors shared across domain contracts, storage ports, and services.
var (
	ErrNotFound      = errors.New("domain: not found")
	ErrConflict      = errors.New("domain: conflict")
	ErrInvalid       = errors.New("domain: invalid input")
	ErrForbidden     = errors.New("domain: forbidden")
	ErrRealmRetired  = errors.New("domain: realm id is permanently retired")
	ErrRealmNotEmpty = errors.New("domain: realm is not empty")
)
