package client

import (
	"VoQuic/internal/proto"
	"context"
	"fmt"
)

// SendRawMessage 用于 hacker 模式：绕过正常接口发送伪造字段的报文
func SendRawMessage(c *Client, ctx context.Context, msg *proto.Message) error {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)

	if err := writer.WriteMessage(msg); err != nil {
		return fmt.Errorf("write raw message: %w", err)
	}

	return nil
}
