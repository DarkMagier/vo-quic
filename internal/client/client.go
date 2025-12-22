// internal/client/client.go
package client

import (
	"VoQuic/internal/proto"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/quic-go/quic-go"
)

type Client struct {
	conn *quic.Conn
}

func NewClient(ctx context.Context, addr string, tlsConf *tls.Config) (*Client, error) {
	qconf := &quic.Config{
		KeepAlivePeriod: 10 * time.Second,
		MaxIdleTimeout:  5 * time.Minute,
	}
	conn, err := quic.DialAddr(ctx, addr, tlsConf, qconf)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

func (c *Client) Close(code quic.ApplicationErrorCode, msg string) error {
	return c.conn.CloseWithError(code, msg)
}

// 发起通话 INVITE
func (c *Client) SendInvite(ctx context.Context, to string) error {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	callID := []byte(fmt.Sprintf("call-%d", time.Now().UnixNano()))
	msg := &proto.Message{
		Type:     proto.MsgTypeInvite,
		CallID:   callID,
		ToNumber: to,
	}
	if err := writer.WriteMessage(msg); err != nil {
		return fmt.Errorf("write invite: %w", err)
	}
	return nil
}

// 发送短信 MESSAGE
func (c *Client) SendMessage(ctx context.Context, to, text string) error {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	callID := []byte(fmt.Sprintf("msg-%d", time.Now().UnixNano()))
	msg := &proto.Message{
		Type:     proto.MsgTypeMessage,
		CallID:   callID,
		ToNumber: to,
		Text:     text,
	}
	if err := writer.WriteMessage(msg); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	return nil
}

// 接听 ACCEPT（可选增强）
func (c *Client) SendAccept(ctx context.Context, to string, callID []byte) error {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	msg := &proto.Message{
		Type:     proto.MsgTypeAccept,
		CallID:   callID,
		ToNumber: to,
	}
	if err := writer.WriteMessage(msg); err != nil {
		return fmt.Errorf("write accept: %w", err)
	}
	return nil
}

// 挂断 BYE（可选增强）
func (c *Client) SendBye(ctx context.Context, to string, callID []byte, reason string) error {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	msg := &proto.Message{
		Type:     proto.MsgTypeBye,
		CallID:   callID,
		ToNumber: to,
		Reason:   reason,
	}
	if err := writer.WriteMessage(msg); err != nil {
		return fmt.Errorf("write bye: %w", err)
	}
	return nil
}

// 监听服务器转发来的所有消息（来电 / 短信 / 接听 / 挂断）
func (c *Client) ListenIncoming(ctx context.Context, handler func(*proto.Message)) {
	go func() {
		for {
			stream, err := c.conn.AcceptStream(ctx)
			if err != nil {
				if err == io.EOF || ctx.Err() != nil {
					return
				}
				log.Println("client accept stream err:", err)
				return
			}
			go func(s *quic.Stream) {
				defer func(s *quic.Stream) {
					err := s.Close()
					if err != nil {

					}
				}(s)
				fr := proto.NewFramedReader(s)
				for {
					msg, err := fr.Next()
					if err != nil {
						if err != io.EOF {
							log.Println("client read msg err:", err)
						}
						return
					}
					handler(msg)
				}
			}(stream)
		}
	}()
}
