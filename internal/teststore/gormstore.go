//go:build gormstore

package teststore

import (
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/alex-savin/go-auth-x/store/gormstore"
)

type Store = gormstore.Store

// New opens a store on a database file of the test's own, removed when the test ends.
func New(t testing.TB) *Store {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "t.db") + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(OFF)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if conns, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = conns.Close() }) // before TempDir's own clean-up
	}
	s, err := gormstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
