package guestagent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

const (
	maxFileChunk = 16 << 20
	defaultChunk = 4096
	maxOpenFiles = 64
	firstHandle  = 1000 // the handles of qemu-ga start there too
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

type fileTable struct {
	mu    sync.Mutex
	next  int64
	files map[int64]*os.File
}

func newFileTable() *fileTable { return &fileTable{next: firstHandle, files: map[int64]*os.File{}} }

// openFlags maps an fopen mode ("r", "w", "a", "r+", "w+", "a+", each with an optional "b") to open flags.
func openFlags(mode string) (int, bool) {
	switch mode {
	case "", "r", "rb":
		return os.O_RDONLY, true
	case "w", "wb":
		return os.O_WRONLY | os.O_CREATE | os.O_TRUNC, true
	case "a", "ab":
		return os.O_WRONLY | os.O_CREATE | os.O_APPEND, true
	case "r+", "rb+", "r+b":
		return os.O_RDWR, true
	case "w+", "wb+", "w+b":
		return os.O_RDWR | os.O_CREATE | os.O_TRUNC, true
	case "a+", "ab+", "a+b":
		return os.O_RDWR | os.O_CREATE | os.O_APPEND, true
	}
	return 0, false
}

func (t *fileTable) open(args json.RawMessage) (any, error) {
	var in struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	if in.Path == "" {
		return nil, failf("missing argument: path")
	}
	flags, ok := openFlags(in.Mode)
	if !ok {
		return nil, failf("invalid file open mode %q", in.Mode)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.files) >= maxOpenFiles {
		return nil, failf("too many open files (%d)", maxOpenFiles)
	}
	f, err := os.OpenFile(in.Path, flags, 0o644)
	if err != nil {
		return nil, failf("cannot open %s: %v", in.Path, err)
	}
	h := t.next
	t.next++
	t.files[h] = f
	return h, nil
}

func (t *fileTable) get(h *int64) (*os.File, error) {
	if h == nil {
		return nil, failf("missing argument: handle")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[*h]
	if !ok {
		return nil, failf("handle %d is not open", *h)
	}
	return f, nil
}

func (t *fileTable) read(args json.RawMessage) (any, error) {
	var in struct {
		Handle *int64 `json:"handle"`
		Count  *int64 `json:"count"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	f, err := t.get(in.Handle)
	if err != nil {
		return nil, err
	}
	count := int64(defaultChunk)
	if in.Count != nil {
		count = *in.Count
	}
	if count < 0 || count > maxFileChunk {
		return nil, failf("count must be between 0 and %d", maxFileChunk)
	}
	buf := make([]byte, count)
	n, err := io.ReadFull(f, buf)
	eof := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	if err != nil && !eof {
		return nil, failf("read failed: %v", err)
	}
	return map[string]any{"count": n, "buf-b64": base64.StdEncoding.EncodeToString(buf[:n]), "eof": eof}, nil
}

func (t *fileTable) write(args json.RawMessage) (any, error) {
	var in struct {
		Handle *int64 `json:"handle"`
		Buf    string `json:"buf-b64"`
		Count  *int   `json:"count"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	f, err := t.get(in.Handle)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(in.Buf)
	if err != nil {
		return nil, failf("buf-b64 is not base64: %v", err)
	}
	if in.Count != nil {
		if *in.Count < 0 || *in.Count > len(data) {
			return nil, failf("count %d is larger than the data (%d bytes)", *in.Count, len(data))
		}
		data = data[:*in.Count]
	}
	n, err := f.Write(data)
	if err != nil {
		return nil, failf("write failed: %v", err)
	}
	return map[string]any{"count": n, "eof": false}, nil
}

func (t *fileTable) close(args json.RawMessage) (any, error) {
	var in struct {
		Handle *int64 `json:"handle"`
	}
	if err := decodeArgs(args, &in); err != nil {
		return nil, err
	}
	f, err := t.get(in.Handle)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	delete(t.files, *in.Handle)
	t.mu.Unlock()
	if err := f.Close(); err != nil {
		return nil, failf("close failed: %v", err)
	}
	return nil, nil
}
