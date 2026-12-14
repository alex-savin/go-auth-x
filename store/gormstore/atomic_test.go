package gormstore

import (
	"database/sql"
	"database/sql/driver"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The single-use checks (a token redeemed once, an email code's attempt budget, a signup password
// only while the email is unverified) are each decided by one conditional statement, so they hold
// whatever the database's transactions do. These tests run them on a SQLite driver whose
// transactions do nothing (each statement commits on its own), many at once.

type noTxDriver struct{ driver.Driver }

func (d noTxDriver) Open(name string) (driver.Conn, error) {
	c, err := d.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return noTxConn{c}, nil
}

type noTxConn struct{ driver.Conn }

func (noTxConn) Begin() (driver.Tx, error) { return noTx{}, nil }

type noTx struct{}

func (noTx) Commit() error   { return nil }
func (noTx) Rollback() error { return nil }

var registerNoTx sync.Once

func noTxStore(t *testing.T) *Store {
	t.Helper()
	registerNoTx.Do(func() {
		db, err := sql.Open(sqlite.DriverName, ":memory:")
		if err != nil {
			panic(err)
		}
		sql.Register("sqlite-notx", noTxDriver{db.Driver()})
		_ = db.Close()
	})
	dsn := filepath.Join(t.TempDir(), "authx.db") + "?_pragma=busy_timeout(10000)"
	db, err := gorm.Open(&sqlite.Dialector{DriverName: "sqlite-notx", DSN: dsn}, &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// atOnce runs f n times concurrently, started together, and counts the calls that returned true.
func atOnce(n int, f func() bool) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	start := make(chan struct{})
	won := 0
	for range n {
		wg.Go(func() {
			<-start
			if f() {
				mu.Lock()
				won++
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	return won
}

func TestSingleUseWithoutTransactions(t *testing.T) {
	const n = 20
	for round := range 5 { // a race shows up some of the time: try it a few times
		s := noTxStore(t)
		exp := time.Now().Add(time.Hour)

		tok := []byte{byte(round), 1, 2, 3}
		if err := s.CreateToken("magic", "", "a@x.com", tok, exp); err != nil {
			t.Fatal(err)
		}
		if got := atOnce(n, func() bool { _, err := s.ConsumeToken("magic", tok); return err == nil }); got != 1 {
			t.Fatalf("round %d: a single-use token was redeemed %d times", round, got)
		}

		good, bad := []byte("right code"), []byte("wrong code")
		if err := s.CreateEmailOTP("login", "b@x.com", good, exp, 5); err != nil {
			t.Fatal(err)
		}
		atOnce(n, func() bool { _, err := s.VerifyEmailOTP("login", "b@x.com", bad); return err == nil })
		if _, err := s.VerifyEmailOTP("login", "b@x.com", good); err == nil {
			t.Fatalf("round %d: %d wrong guesses at once left a 5-guess code usable", round, n)
		}

		if err := s.CreateEmailOTP("login", "c@x.com", good, exp, 5); err != nil {
			t.Fatal(err)
		}
		if got := atOnce(n, func() bool { _, err := s.VerifyEmailOTP("login", "c@x.com", good); return err == nil }); got != 1 {
			t.Fatalf("round %d: one email code signed in %d times", round, got)
		}
	}
}

// Expired and exhausted codes and tokens stay refused, and a wrong guess spends the budget.
func TestSingleUseRules(t *testing.T) {
	s := newStore(t)
	past, exp := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)

	if err := s.CreateToken("magic", "", "a@x.com", []byte("old"), past); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeToken("magic", []byte("old")); err == nil {
		t.Fatal("an expired token was redeemed")
	}
	if _, err := s.ConsumeToken("magic", []byte("none")); err == nil {
		t.Fatal("an unknown token was redeemed")
	}
	if err := s.CreateToken("magic", "", "a@x.com", []byte("t"), exp); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeToken("other", []byte("t")); err == nil {
		t.Fatal("a token was redeemed for another purpose")
	}
	if c, err := s.ConsumeToken("magic", []byte("t")); err != nil || c.Email != "a@x.com" {
		t.Fatalf("redeem = %+v %v", c, err)
	}
	if _, err := s.ConsumeToken("magic", []byte("t")); err == nil {
		t.Fatal("a token was redeemed twice")
	}

	good, bad := []byte("right"), []byte("wrong")
	if err := s.CreateEmailOTP("login", "b@x.com", good, past, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyEmailOTP("login", "b@x.com", good); err == nil {
		t.Fatal("an expired code was accepted")
	}
	if err := s.CreateEmailOTP("login", "b@x.com", good, exp, 3); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.VerifyEmailOTP("login", "b@x.com", bad); err == nil {
			t.Fatal("a wrong code was accepted")
		}
	}
	if c, err := s.VerifyEmailOTP("login", "b@x.com", good); err != nil || c.Email != "b@x.com" {
		t.Fatalf("the right code on the last try = %+v %v", c, err)
	}
	if err := s.CreateEmailOTP("login", "b@x.com", good, exp, 3); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, _ = s.VerifyEmailOTP("login", "b@x.com", bad)
	}
	if _, err := s.VerifyEmailOTP("login", "b@x.com", good); err == nil {
		t.Fatal("the right code was accepted after the budget ran out")
	}

	u, _ := s.CreateLocalUser("d@x.com", "D")
	if ok, err := s.SetPasswordHashIfUnverified(u.ID, "h1", "bcrypt"); !ok || err != nil {
		t.Fatalf("set on an unverified account = %v %v", ok, err)
	}
	if ok, err := s.SetPasswordHashIfUnverified(u.ID, "h2", "bcrypt"); !ok || err != nil {
		t.Fatalf("replace on an unverified account = %v %v", ok, err)
	}
	if h, _, err := s.PasswordHash(u.ID); err != nil || h != "h2" {
		t.Fatalf("hash = %q %v", h, err)
	}
	if err := s.VerifyEmailKeepingPassword(u.ID, "h2"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.SetPasswordHashIfUnverified(u.ID, "h3", "bcrypt"); ok || err != nil {
		t.Fatalf("set on a verified account = %v %v", ok, err)
	}
	if h, _, _ := s.PasswordHash(u.ID); h != "h2" {
		t.Fatalf("a verified account's password changed to %q", h)
	}
	if ok, _ := s.SetPasswordHashIfUnverified("999999", "h", "bcrypt"); ok {
		t.Fatal("set a password for a user that doesn't exist")
	}
}
