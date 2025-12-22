// internal/server/server.go
package server

import (
	"VoQuic/internal/certs"
	"VoQuic/internal/proto"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

type Server struct {
	tlsConf  *tls.Config
	quicConf *quic.Config
	addr     string

	mu    sync.RWMutex
	conns map[string]*quic.Conn // Number -> Connection
}

func NewServer(addr string, tlsConf *tls.Config) *Server {
	return &Server{
		addr:    addr,
		tlsConf: tlsConf,
		quicConf: &quic.Config{
			KeepAlivePeriod: 10 * time.Second,
			MaxIdleTimeout:  5 * time.Minute,
		},
		conns: make(map[string]*quic.Conn),
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := quic.ListenAddr(s.addr, s.tlsConf, s.quicConf)
	if err != nil {
		return err
	}
	log.Printf("VoQuic server listening on %s\n", s.addr)

	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn *quic.Conn) {
	state := conn.ConnectionState().TLS
	if len(state.PeerCertificates) == 0 {
		log.Println("no client cert, closing")
		conn.CloseWithError(0, "no client cert")
		return
	}

	id, err := certs.FromCertificate(state.PeerCertificates[0])
	if err != nil {
		log.Println("parse identity failed:", err)
		conn.CloseWithError(0, "bad identity")
		return
	}

	s.mu.Lock()
	s.conns[id.Number] = conn
	s.mu.Unlock()

	log.Printf("new connection from [%s] displayName=[%s] op=[%s] level=L%d\n",
		id.Number, id.DisplayName, id.Operator, id.Level)

	defer func() {
		s.mu.Lock()
		delete(s.conns, id.Number)
		s.mu.Unlock()
		conn.CloseWithError(0, "bye")
		log.Printf("connection for %s closed\n", id.Number)
	}()

	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			if err == io.EOF {
				log.Println("connection closed by client", id.Number)
			} else {
				log.Println("accept stream err:", err)
			}
			return
		}
		go s.handleSignalStream(id, stream)
	}
}

func (s *Server) handleSignalStream(id *certs.Identity, stream *quic.Stream) {
	defer stream.Close()
	fr := proto.NewFramedReader(stream)

	for {
		msg, err := fr.Next()
		if err != nil {
			if err != io.EOF {
				log.Println("read msg err:", err)
			}
			return
		}

		// 给报文补上发送方元信息
		msg.FromNumber = id.Number
		msg.FromDisplayName = id.DisplayName
		msg.FromOperator = id.Operator
		msg.FromLevel = uint8(id.Level)

		switch msg.Type {
		case proto.MsgTypeInvite:
			log.Printf("INVITE from=%s to=%s callID=%x\n",
				id.Number, msg.ToNumber, msg.CallID)
			s.forwardTo(msg.ToNumber, msg)

		case proto.MsgTypeMessage:
			log.Printf("MESSAGE from=%s to=%s text=%q\n",
				id.Number, msg.ToNumber, msg.Text)
			s.forwardTo(msg.ToNumber, msg)

		case proto.MsgTypeAccept:
			log.Printf("ACCEPT by=%s callID=%x\n", id.Number, msg.CallID)
			s.forwardTo(msg.ToNumber, msg)

		case proto.MsgTypeBye:
			log.Printf("BYE by=%s callID=%x reason=%s\n",
				id.Number, msg.CallID, msg.Reason)
			s.forwardTo(msg.ToNumber, msg)

		default:
			log.Printf("unknown msg type=%d\n", msg.Type)
		}
	}
}

// 把消息转发给目标号码
func (s *Server) forwardTo(toNumber string, msg *proto.Message) {
	s.mu.RLock()
	dstConn, ok := s.conns[toNumber]
	s.mu.RUnlock()

	if !ok {
		log.Printf("no active connection for %s, drop msg type=%d\n", toNumber, msg.Type)
		return
	}

	stream, err := dstConn.OpenStreamSync(context.Background())
	if err != nil {
		log.Printf("open stream to %s failed: %v\n", toNumber, err)
		return
	}
	defer stream.Close()

	fw := proto.NewFramedWriter(stream)
	if err := fw.WriteMessage(msg); err != nil {
		log.Printf("forward to %s failed: %v\n", toNumber, err)
		return
	}
}

func NewTLSConfig(serverCert, serverKey string, clientCA *x509.CertPool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCA,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"voquic-1"},
	}, nil
}
