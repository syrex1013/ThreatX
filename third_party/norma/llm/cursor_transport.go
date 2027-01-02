package llm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm/cursorproto"
	"google.golang.org/protobuf/proto"
)

const (
	cursorRunSSEPath    = "/agent.v1.AgentService/RunSSE"
	cursorBidiAppendPath = "/aiserver.v1.BidiService/BidiAppend"
)

type cursorHTTP1Run struct {
	client    *http.Client
	baseURL   string
	headers   map[string]string
	requestID string

	mu            sync.Mutex
	pending       []cursorPendingAppend
	appendSeq     atomic.Int64
	activeAppends int
	closed        bool
	ended         bool
	failOnce      sync.Once
	onFail        func(error)
}

type cursorPendingAppend struct {
	seq  int64
	data []byte
}

func newCursorHTTP1Run(client *http.Client, baseURL string, headers map[string]string, requestID string) *cursorHTTP1Run {
	return &cursorHTTP1Run{
		client:    client,
		baseURL:   strings.TrimRight(baseURL, "/"),
		headers:   headers,
		requestID: requestID,
	}
}

func (r *cursorHTTP1Run) start(ctx context.Context, onData func([]byte), onEnd func(), onErr func(error)) {
	r.onFail = onErr
	reqBody := frameConnectMessage(mustMarshalProto(&cursorproto.BidiRequestId{RequestId: r.requestID}), 0)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+cursorRunSSEPath, strings.NewReader(string(reqBody)))
	if err != nil {
		onErr(err)
		return
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		onErr(err)
		return
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		onErr(classifyConnectHTTPError(resp.StatusCode, raw))
		return
	}
	go func() {
		defer resp.Body.Close()
		defer onEnd()
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				onData(buf[:n])
			}
			if err != nil {
				if err != io.EOF {
					r.fail(err)
				}
				return
			}
		}
	}()
}

func (r *cursorHTTP1Run) write(frame []byte) {
	payload, err := connectPayloadFromFrame(frame)
	if err != nil {
		r.fail(err)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.ended {
		return
	}
	r.pending = append(r.pending, cursorPendingAppend{seq: r.appendSeq.Add(1), data: payload})
	r.pumpAppendsLocked(context.Background())
}

func (r *cursorHTTP1Run) pumpAppendsLocked(ctx context.Context) {
	for !r.closed && r.activeAppends < 16 {
		if len(r.pending) == 0 {
			return
		}
		item := r.pending[0]
		r.pending = r.pending[1:]
		r.activeAppends++
		go func(it cursorPendingAppend) {
			err := r.sendAppend(ctx, it)
			r.mu.Lock()
			defer r.mu.Unlock()
			r.activeAppends--
			if err != nil {
				r.failLocked(err)
			} else {
				r.pumpAppendsLocked(ctx)
			}
		}(item)
	}
}

func (r *cursorHTTP1Run) sendAppend(ctx context.Context, item cursorPendingAppend) error {
	body := mustMarshalProto(&cursorproto.BidiAppendRequest{
		RequestId:   &cursorproto.BidiRequestId{RequestId: r.requestID},
		AppendSeqno: item.seq,
		DataBinary:  item.data,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+cursorBidiAppendPath, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("content-type", "application/proto")
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return classifyConnectHTTPError(resp.StatusCode, raw)
}

func (r *cursorHTTP1Run) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failLocked(err)
}

func (r *cursorHTTP1Run) failLocked(err error) {
	if r.closed {
		return
	}
	r.closed = true
	r.pending = nil
	r.failOnce.Do(func() {
		if r.onFail != nil {
			r.onFail(err)
		}
	})
}

func (r *cursorHTTP1Run) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.pending = nil
}

func mustMarshalProto(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}