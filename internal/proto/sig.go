// internal/proto/sig.go
package proto

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// 消息类型
const (
	MsgTypeInvite  uint8 = 1
	MsgTypeAccept  uint8 = 2
	MsgTypeBye     uint8 = 3
	MsgTypeMessage uint8 = 4
)

// VoQuic 信令消息
type Message struct {
	Type   uint8
	CallID []byte

	ToNumber string
	Text     string
	Reason   string

	// 发送方元信息（由服务器填充，让对方看到你是谁）
	FromNumber      string
	FromDisplayName string
	FromOperator    string
	FromLevel       uint8
}

// ===== 基础编码工具 =====

func writeBytes(buf *bytes.Buffer, b []byte) error {
	if len(b) > 0xFFFF {
		return fmt.Errorf("field too long")
	}
	if err := binary.Write(buf, binary.BigEndian, uint16(len(b))); err != nil {
		return err
	}
	if len(b) > 0 {
		if _, err := buf.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func writeString(buf *bytes.Buffer, s string) error {
	return writeBytes(buf, []byte(s))
}

func readBytes(r io.Reader) ([]byte, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func readString(r io.Reader) (string, error) {
	b, err := readBytes(r)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ===== 编码 / 解码 =====

func Encode(w io.Writer, msg *Message) error {
	var buf bytes.Buffer

	// Type
	if err := buf.WriteByte(msg.Type); err != nil {
		return err
	}

	// CallID
	if err := writeBytes(&buf, msg.CallID); err != nil {
		return err
	}

	// ToNumber, Text, Reason
	if err := writeString(&buf, msg.ToNumber); err != nil {
		return err
	}
	if err := writeString(&buf, msg.Text); err != nil {
		return err
	}
	if err := writeString(&buf, msg.Reason); err != nil {
		return err
	}

	// From 元信息
	if err := writeString(&buf, msg.FromNumber); err != nil {
		return err
	}
	if err := writeString(&buf, msg.FromDisplayName); err != nil {
		return err
	}
	if err := writeString(&buf, msg.FromOperator); err != nil {
		return err
	}
	if err := buf.WriteByte(msg.FromLevel); err != nil {
		return err
	}

	_, err := w.Write(buf.Bytes())
	return err
}

func Decode(r io.Reader) (*Message, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return nil, err
	}
	m := &Message{Type: t[0]}

	var err error

	// CallID
	m.CallID, err = readBytes(r)
	if err != nil {
		return nil, err
	}

	// ToNumber, Text, Reason
	if m.ToNumber, err = readString(r); err != nil {
		return nil, err
	}
	if m.Text, err = readString(r); err != nil {
		return nil, err
	}
	if m.Reason, err = readString(r); err != nil {
		return nil, err
	}

	// From 元信息
	if m.FromNumber, err = readString(r); err != nil {
		return nil, err
	}
	if m.FromDisplayName, err = readString(r); err != nil {
		return nil, err
	}
	if m.FromOperator, err = readString(r); err != nil {
		return nil, err
	}

	var lvl [1]byte
	if _, err := io.ReadFull(r, lvl[:]); err != nil {
		return nil, err
	}
	m.FromLevel = lvl[0]

	return m, nil
}

// ===== FramedReader / FramedWriter =====

type FramedReader struct {
	r io.Reader
}

func NewFramedReader(r io.Reader) *FramedReader {
	return &FramedReader{r: r}
}

func (fr *FramedReader) Next() (*Message, error) {
	return Decode(fr.r)
}

type FramedWriter struct {
	w io.Writer
}

func NewFramedWriter(w io.Writer) *FramedWriter {
	return &FramedWriter{w: w}
}

func (fw *FramedWriter) WriteMessage(msg *Message) error {
	return Encode(fw.w, msg)
}
