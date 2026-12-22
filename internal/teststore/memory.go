//go:build !gormstore

// Package teststore is the store the tests of every package run on: the in-memory one, or with
// "-tags gormstore" the GORM one on SQLite. The behavior the tests pin is the library's on either
// store, and a bug in one store alone (ids mixed up in a query, say) shows only when they run on it.
package teststore

import (
	"testing"

	"github.com/alex-savin/go-auth-x/store/memory"
)

type Store = memory.Store

// New returns an empty store for a test.
func New(testing.TB) *Store { return memory.New() }
