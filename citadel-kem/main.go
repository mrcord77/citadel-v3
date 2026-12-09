//go:build linux

// citadel-kem serves one immutable key version on a supervisor-owned Unix socket.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/xwing"
)

type decapsulator func([]byte) ([]byte, error)
type algorithm struct {
	seedSize, ciphertextSize int
	derive                   func([]byte) ([]byte, decapsulator, error)
}

func circlAlgorithm(s kem.Scheme) algorithm {
	return algorithm{s.SeedSize(), s.CiphertextSize(), func(seed []byte) ([]byte, decapsulator, error) {
		pk, sk := s.DeriveKeyPair(seed)
		raw, err := pk.MarshalBinary()
		return raw, func(ct []byte) ([]byte, error) { return s.Decapsulate(sk, ct) }, err
	}}
}

var algorithms = map[string]algorithm{
	"xwing":       circlAlgorithm(xwing.Scheme()),
	"ml-kem-768":  circlAlgorithm(mlkem768.Scheme()),
	"ml-kem-1024": circlAlgorithm(mlkem1024.Scheme()),
}

type version struct {
	release     bool
	scheme      algorithm
	decapsulate decapsulator
	pk          []byte
	id          string
}

func load(name, filename, witnessID string) (*version, error) {
	scheme, ok := algorithms[name]
	if !ok {
		return nil, errors.New("unknown KEM")
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("expected owner-private seed credential")
	}
	prefix := []byte(seedPrefix(name, witnessID))
	encoded, err := io.ReadAll(io.LimitReader(f, int64(len(prefix)+scheme.seedSize+1)))
	defer clear(encoded)
	if err != nil || len(encoded) != len(prefix)+scheme.seedSize || !bytes.HasPrefix(encoded, prefix) {
		return nil, errors.New("invalid algorithm-bound seed credential")
	}
	raw, open, err := scheme.derive(encoded[len(prefix):])
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	return &version{scheme: scheme, decapsulate: open, pk: raw, id: name + "-" + hex.EncodeToString(digest[:])}, nil
}

// Lock the directory itself so removing the active marker does not replace the lock.
func withLock(dir string, mode int, action func(*os.File) error) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), mode); err != nil {
		return err
	}
	return action(f)
}

func enroll(root, id string) error {
	return enrollSlot(root, id, "")
}

func enrollSlot(root, id, marker string) error {
	dir := filepath.Join(root, id)
	stage, err := os.MkdirTemp(root, ".enrolling-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	f, err := os.OpenFile(filepath.Join(stage, "active"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0444)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if marker != "" {
		if err = writeMarker(filepath.Join(stage, "guard"), marker); err != nil {
			return err
		}
	}
	if err = os.Chmod(stage, 0755); err != nil {
		return err
	}
	for _, p := range []string{stage, root} {
		if p == root {
			if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, dir, unix.RENAME_NOREPLACE); err != nil {
				return err
			}
		}
		d, err := os.Open(p)
		if err != nil {
			return err
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func disable(root, id string) error {
	if !validID(id) {
		return errors.New("invalid version ID")
	}
	dir := filepath.Join(root, id)
	return withLock(dir, syscall.LOCK_EX, func(f *os.File) error {
		if _, err := os.Lstat(filepath.Join(dir, "guard")); !os.IsNotExist(err) {
			return errors.New("guarded version requires disable-guarded")
		}
		return clearActive(f)
	})
}

func clearActive(f *os.File) error {
	err := os.Remove(filepath.Join(f.Name(), "active"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return f.Sync()
}

func validID(id string) bool {
	for name := range algorithms {
		if len(id) == len(name)+65 && id[:len(name)+1] == name+"-" {
			_, err := hex.DecodeString(id[len(name)+1:])
			return err == nil
		}
	}
	return false
}

type peerKey struct{}

func peerContext(ctx context.Context, c net.Conn) context.Context {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	sc, err := u.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *syscall.Ucred
	var peerErr error
	if err = sc.Control(func(fd uintptr) {
		cred, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || peerErr != nil || cred == nil {
		return ctx
	}
	return context.WithValue(ctx, peerKey{}, cred.Uid)
}

func (v *version) handler(root, witness, witnessID string, allowed uint32) http.Handler {
	mux := http.NewServeMux()
	for _, op := range []string{"public-key", "decapsulate"} {
		method := "GET"
		if op == "decapsulate" {
			method = "POST"
		}
		mux.HandleFunc(method+" /v1/kem/"+v.id+"/"+op, func(w http.ResponseWriter, r *http.Request) {
			uid, ok := r.Context().Value(peerKey{}).(uint32)
			w.Header().Set("Cache-Control", "no-store")
			status := http.StatusForbidden
			defer func() {
				log.Printf("version=%s operation=%s uid=%d identified=%t status=%d", v.id, op, uid, ok, status)
			}()
			if !ok || uid != allowed {
				http.Error(w, "denied", status)
				return
			}
			var ct []byte
			if op == "decapsulate" {
				var err error
				ct, err = io.ReadAll(io.LimitReader(r.Body, int64(v.scheme.ciphertextSize+1)))
				if err != nil || len(ct) != v.scheme.ciphertextSize {
					status = 400
					http.Error(w, "invalid ciphertext size", status)
					return
				}
			}
			err := authorized(root, witness, witnessID, v.id, func() error {
				var err error
				result := v.pk
				if op == "decapsulate" {
					if v.release {
						if err := allowRelease(witness, witnessID, v.id, ct); err != nil {
							return err
						}
					}
					result, err = v.decapsulate(ct)
					if err != nil {
						return err
					}
					defer clear(result)
				}
				status = 200
				w.Header().Set("Content-Type", "application/octet-stream")
				_, err = w.Write(result)
				return err
			})
			if err != nil && status != 200 {
				http.Error(w, "denied", status)
			}
		})
	}
	return mux
}

func run(args []string) error {
	if handled, err := importCommand(args); handled {
		return err
	}
	if len(args) > 0 && (args[0] == "link-client" || args[0] == "link-server") {
		return runProviderLink(args)
	}
	if len(args) == 2 && args[0] == "init-witness" {
		return initWitness(args[1])
	}
	var witness, witnessID string
	release := len(args) > 0 && strings.HasSuffix(args[0], "-release")
	if release {
		args = append([]string(nil), args...)
		args[0] = strings.TrimSuffix(args[0], "-release") + "-guarded"
	}
	if len(args) > 0 && strings.HasSuffix(args[0], "-guarded") {
		lengths := map[string]int{"generate-guarded": 3, "enroll-guarded": 5, "serve-guarded": 6, "disable-guarded": 4}
		if len(args) != lengths[args[0]] {
			return errors.New("guarded command requires witness directory as last argument")
		}
		witness = args[len(args)-1]
		var err error
		witnessID, err = readWitness(witness)
		if err != nil {
			return err
		}
		args = append([]string(nil), args[:len(args)-1]...)
		args[0] = strings.TrimSuffix(args[0], "-guarded")
	}
	seedBinding := witnessID
	if release {
		seedBinding = "release-v1:" + witnessID
	}
	if len(args) == 2 && args[0] == "generate" {
		scheme, ok := algorithms[args[1]]
		if !ok {
			return errors.New("unknown KEM")
		}
		fi, err := os.Stdout.Stat()
		if err != nil || (fi.Mode()&os.ModeNamedPipe == 0 && (!fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0)) {
			return errors.New("redirect seed to credential provisioner")
		}
		seed := make([]byte, scheme.seedSize)
		defer clear(seed)
		rand.Read(seed)
		if _, err = fmt.Fprint(os.Stdout, seedPrefix(args[1], seedBinding)); err != nil {
			return err
		}
		_, err = os.Stdout.Write(seed)
		return err
	}
	if len(args) == 3 && args[0] == "disable" {
		if !validID(args[2]) {
			return errors.New("invalid version ID")
		}
		var err error
		if witness != "" {
			err = disableGuarded(args[1], witness, witnessID, args[2])
		} else {
			err = disable(args[1], args[2])
		}
		log.Printf("operation=disable version=%s operator_uid=%d guarded=%t acknowledged=%t", args[2], os.Geteuid(), witness != "", err == nil)
		return err
	}
	if len(args) < 4 {
		return errors.New("usage: generate ALGORITHM | enroll ALGORITHM SEED AUTHORITY | disable AUTHORITY VERSION | serve ALGORITHM SEED AUTHORITY CLIENT_UID (Unix socket fd 3)")
	}
	v, err := load(args[1], args[2], seedBinding)
	if err != nil {
		return err
	}
	v.release = release
	switch {
	case args[0] == "enroll" && len(args) == 4:
		if witness != "" {
			err = enrollGuarded(args[3], witness, witnessID, v.id)
		} else {
			err = enroll(args[3], v.id)
		}
		if err == nil {
			fmt.Println(v.id)
		}
		return err
	case args[0] == "serve" && len(args) == 5:
		uid, err := strconv.ParseUint(args[4], 10, 32)
		if err != nil {
			return err
		}
		file := os.NewFile(3, "inherited socket")
		listener, err := net.FileListener(file)
		file.Close()
		if err != nil {
			return err
		}
		defer listener.Close()
		if _, ok := listener.(*net.UnixListener); !ok {
			return errors.New("Unix socket required")
		}
		srv := http.Server{Handler: v.handler(args[3], witness, witnessID, uint32(uid)), ConnContext: peerContext, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
		return srv.Serve(listener)
	default:
		return errors.New("invalid command or arguments")
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
