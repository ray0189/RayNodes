package protocol

import (
	"encoding/binary"
	"errors"
	"io"
)

const MaxTermFrame = 64 << 10

func WriteTermFrame(w io.Writer, t byte, p []byte) error {
	if len(p) > MaxTermFrame {
		return errors.New("terminal frame too large")
	}
	b := make([]byte, 5+len(p))
	b[0] = t
	binary.BigEndian.PutUint32(b[1:], uint32(len(p)))
	copy(b[5:], p)
	_, err := w.Write(b)
	return err
}

func ReadTermFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxTermFrame {
		return 0, nil, errors.New("terminal frame too large")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return h[0], p, err
}
