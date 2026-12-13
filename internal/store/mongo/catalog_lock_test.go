package mongo

import (
	"context"
	"testing"
	"time"
)

func TestCatalogLock_SerializesSameURI(t *testing.T) {
	const uri = "mongodb://127.0.0.1:27017"
	release, err := acquireCatalogLock(uri)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		close(started)
		rel, err := acquireCatalogLock(uri)
		if err != nil {
			t.Error(err)
			close(done)
			return
		}
		rel()
		close(done)
	}()
	<-started
	select {
	case <-done:
		release()
		t.Fatal("second lock acquired while the first was held")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("second lock did not acquire after release")
	}
}

func TestCatalogLock_IndependentPerURI(t *testing.T) {
	release, err := acquireCatalogLock("mongodb://127.0.0.1:27017")
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	got := make(chan error, 1)
	go func() {
		rel, err := acquireCatalogLock("mongodb://127.0.0.1:27018")
		if err == nil {
			rel()
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("lock for a different URI blocked")
	}
}

func TestWaitReady_Unreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- WaitReady("mongodb://127.0.0.1:1", time.Second)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error")
		}
	case <-ctx.Done():
		t.Fatal("WaitReady hung past its budget on a refused port")
	}
}

func TestWaitReady_RejectsEmpty(t *testing.T) {
	if err := WaitReady("  ", time.Second); err == nil {
		t.Fatal("expected error")
	}
	if err := WaitReady("mongodb://127.0.0.1:1", 0); err == nil {
		t.Fatal("expected error for zero budget")
	}
}
