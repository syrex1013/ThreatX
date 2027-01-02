package llm

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
)

const (
	connectHeaderBytes       = 5
	connectEndStreamFlag     = 0x02
	connectCompressedFlag    = 0x01
	cursorMaxConnectPayload  = 32 << 20
	cursorDefaultMaxPayload  = 16 << 20
)

func frameConnectMessage(payload []byte, flags byte) []byte {
	out := make([]byte, connectHeaderBytes+len(payload))
	out[0] = flags
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[connectHeaderBytes:], payload)
	return out
}

type connectFrame struct {
	flags   byte
	payload []byte
}

type connectFrameDecoder struct {
	buf []byte
}

func (d *connectFrameDecoder) append(chunk []byte) []connectFrame {
	if len(chunk) > 0 {
		d.buf = append(d.buf, chunk...)
	}
	var frames []connectFrame
	for len(d.buf) >= connectHeaderBytes {
		length := binary.BigEndian.Uint32(d.buf[1:5])
		if length > cursorMaxConnectPayload {
			frames = append(frames, connectFrame{flags: 0xFF, payload: []byte(fmt.Sprintf("oversize frame %d", length))})
			d.buf = nil
			return frames
		}
		total := int(connectHeaderBytes + length)
		if len(d.buf) < total {
			break
		}
		frames = append(frames, connectFrame{
			flags:   d.buf[0],
			payload: append([]byte(nil), d.buf[connectHeaderBytes:total]...),
		})
		d.buf = d.buf[total:]
	}
	return frames
}

func connectPayloadFromFrame(frame []byte) ([]byte, error) {
	if len(frame) < connectHeaderBytes {
		return nil, fmt.Errorf("llm/cursor: invalid connect frame")
	}
	length := binary.BigEndian.Uint32(frame[1:5])
	if int(length) != len(frame)-connectHeaderBytes {
		return nil, fmt.Errorf("llm/cursor: connect frame length mismatch")
	}
	if frame[0]&connectEndStreamFlag != 0 {
		return nil, fmt.Errorf("llm/cursor: %s", formatConnectEndStreamError(frame[connectHeaderBytes:]))
	}
	return frame[connectHeaderBytes:], nil
}

func formatConnectEndStreamError(payload []byte) string {
	var wire struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(payload, &wire) == nil {
		msg := wire.Message
		if msg == "" {
			msg = wire.Error
		}
		if wire.Code != "" && msg != "" {
			return fmt.Sprintf("connect error %s: %s", wire.Code, redactCursorSecrets(msg))
		}
		if msg != "" {
			return redactCursorSecrets(msg)
		}
	}
	return "connect end-stream error"
}

func classifyConnectHTTPError(status int, body []byte) error {
	msg := fmt.Sprintf("cursor request failed (%d)", status)
	var wire struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &wire) == nil && (wire.Message != "" || wire.Code != "") {
		safe := redactCursorSecrets(wire.Message)
		if wire.Code != "" {
			msg = fmt.Sprintf("cursor %s (%d): %s", wire.Code, status, safe)
		} else {
			msg = fmt.Sprintf("cursor error (%d): %s", status, safe)
		}
	}
	return fmt.Errorf("llm: %s", msg)
}