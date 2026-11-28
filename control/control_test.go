//go:build windows

package control

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	t.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-control-test-%d`, time.Now().UnixNano()))
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, func(r Request) Response {
		if r.Cmd == "boom" {
			panic("boom")
		}
		return Response{OK: true, Message: r.Cmd + ":" + r.Profile, Status: &Status{State: StateConnected, Workers: 9}}
	})

	resp, err := Call(Request{Cmd: CmdSwitch, Profile: "s1"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Message != "switch:s1" || resp.Status.Workers != 9 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	resp, err = Call(Request{Cmd: "boom"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Error == "" {
		t.Fatalf("panic must turn into an error response: %+v", resp)
	}
}

func TestCallWithoutServer(t *testing.T) {
	t.Setenv("WDTT_PIPE", `\\.\pipe\wdtt-control-nobody-listens`)
	if _, err := Call(Request{Cmd: CmdStatus}, time.Second); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected ErrNotRunning when nothing listens, got %v", err)
	}
}

// Приложение есть, но отвечает не по протоколу — это не «не запущено».
func TestCallBadResponseIsNotNotRunning(t *testing.T) {
	t.Setenv("WDTT_PIPE", fmt.Sprintf(`\\.\pipe\wdtt-control-test-bad-%d`, time.Now().UnixNano()))
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadBytes('\n') // запрос
		_, _ = c.Write([]byte("not json\n"))
	}()
	_, err = Call(Request{Cmd: CmdStatus}, 5*time.Second)
	if err == nil || errors.Is(err, ErrNotRunning) {
		t.Fatalf("expected a non-ErrNotRunning error, got %v", err)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "last_connect.json")
	for _, data := range []string{"one", "two"} {
		if err := WriteFileAtomic(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != data {
			t.Fatalf("content %q, want %q", b, data)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
