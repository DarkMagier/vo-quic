// cmd/client/main.go
package main

import (
	"VoQuic/internal/certs"
	"VoQuic/internal/client"
	"VoQuic/internal/proto"
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	fmt.Println("=== VoQuic 用户客户端 (电话 + 短信 + 显示元信息) ===")

	reader := bufio.NewReader(os.Stdin)

	// 1. 选择归属运营商
	ops, err := listDirs("ca")
	if err != nil {
		log.Fatal("读取 ca 目录失败:", err)
	}
	if len(ops) == 0 {
		log.Fatal("ca/ 下没有任何运营商目录，请先生成 FR/MM/US")
	}

	fmt.Println("可用归属运营商：")
	for i, name := range ops {
		fmt.Printf("  [%d] %s\n", i, name)
	}
	homeIdx := readInt(reader, "请选择归属运营商序号", 0, 0, len(ops)-1)
	homeOp := ops[homeIdx]
	homeBase := filepath.Join("ca", homeOp)
	fmt.Println("归属运营商 =", homeOp)

	// 2. 选择用户证书
	cliBase := filepath.Join(homeBase, "client")
	users, err := listDirs(cliBase)
	if err != nil || len(users) == 0 {
		log.Fatalf("没有找到用户证书目录: %s", cliBase)
	}

	fmt.Println("可用用户证书：")
	for i, u := range users {
		fmt.Printf("  [%d] %s\n", i, u)
	}
	userIdx := readInt(reader, "请选择用户序号", 0, 0, len(users)-1)
	userDir := filepath.Join(cliBase, users[userIdx])
	cliCertPath := filepath.Join(userDir, "client.pem")
	cliKeyPath := filepath.Join(userDir, "client.key")

	fmt.Println("使用客户端证书:", cliCertPath)

	// 3. 显示当前用户的元信息（从证书解析）
	showSelfIdentity(cliCertPath)

	// 4. 输入服务器地址（可以是任意运营商的服务器，实现漫游）
	addr := readLine(reader, "服务器地址(如 127.0.0.1:4433)", "127.0.0.1:4433")

	// 5. 加载服务器 CA（这里简单用归属运营商 CA，如果你做漫游网关可按需调整）
	serverCAPath := filepath.Join(homeBase, "ca.pem")
	caPem, err := os.ReadFile(serverCAPath)
	if err != nil {
		log.Fatalf("读取 CA 失败: %s", serverCAPath)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caPem) {
		log.Fatal("追加 CA 失败")
	}

	// 6. 加载客户端证书
	cliCert, err := tls.LoadX509KeyPair(cliCertPath, cliKeyPath)
	if err != nil {
		log.Fatal("加载客户端证书失败:", err)
	}

	tlsConf := &tls.Config{
		Certificates:       []tls.Certificate{cliCert},
		RootCAs:            rootPool,
		NextProtos:         []string{"voquic-1"},
		InsecureSkipVerify: true, // demo 环境，忽略 hostname 校验
	}

	// 7. 创建 Client
	ctx := context.Background()
	c, err := client.NewClient(ctx, addr, tlsConf)
	if err != nil {
		log.Fatal("连接服务器失败:", err)
	}
	defer c.Close(0, "bye")

	log.Println("连接成功 →", addr)

	// 8. 启动下行监听：收到对方的 INVITE / MESSAGE / ACCEPT / BYE 时打印对方元信息
	c.ListenIncoming(ctx, func(msg *proto.Message) {
		switch msg.Type {
		case proto.MsgTypeMessage:
			log.Printf("[收到短信] From=%s (%s, %s, L%d) → Text=%q\n",
				msg.FromNumber, msg.FromDisplayName, msg.FromOperator, msg.FromLevel, msg.Text)
		case proto.MsgTypeInvite:
			log.Printf("[来电] From=%s (%s, %s, L%d) → CallID=%x\n",
				msg.FromNumber, msg.FromDisplayName, msg.FromOperator, msg.FromLevel, msg.CallID)
		case proto.MsgTypeAccept:
			log.Printf("[对方已接听] From=%s (%s)\n",
				msg.FromNumber, msg.FromDisplayName)
		case proto.MsgTypeBye:
			log.Printf("[对方挂断] From=%s (%s) Reason=%s\n",
				msg.FromNumber, msg.FromDisplayName, msg.Reason)
		default:
			log.Printf("[收到未知类型] type=%d\n", msg.Type)
		}
	})

	// 9. 操作菜单：电话 + 短信
	for {
		fmt.Println("\n请选择操作：")
		fmt.Println("  [1] 发起通话 (INVITE)")
		fmt.Println("  [2] 发送短信 (MESSAGE)")
		fmt.Println("  [0] 退出")

		act := readInt(reader, "请输入操作编号", 0, 0, 2)
		switch act {
		case 0:
			log.Println("退出客户端")
			return
		case 1:
			to := readLine(reader, "拨号(To)", "+8-810-12300000")
			if err := c.SendInvite(ctx, to); err != nil {
				log.Println("发送 INVITE 失败:", err)
			} else {
				log.Println("已发送 INVITE →", to)
			}
		case 2:
			to := readLine(reader, "发送目标(To)", "+8-810-12300000")
			text := readLine(reader, "短信内容", "你好，这是 VoQuic 测试短信。")
			if err := c.SendMessage(ctx, to, text); err != nil {
				log.Println("发送 MESSAGE 失败:", err)
			} else {
				log.Println("已发送 MESSAGE →", to, text)
			}
		}
	}
}

// 展示当前用户的证书元信息
func showSelfIdentity(certPath string) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		log.Println("读取客户端证书失败:", err)
		return
	}
	block, _ := pem.Decode(data)
	if block == nil {
		log.Println("PEM 解码失败")
		return
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Println("解析 x509 证书失败:", err)
		return
	}
	id, err := certs.FromCertificate(c)
	if err != nil {
		log.Println("解析 VoQuic 身份失败:", err)
		return
	}
	fmt.Printf("当前用户身份：\n  Number=%s\n  Name=%s\n  Op=%s\n  Level=L%d\n",
		id.Number, id.DisplayName, id.Operator, id.Level)
}

// 工具函数
func listDirs(base string) ([]string, error) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func readLine(r *bufio.Reader, prompt, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	s, _ := r.ReadString('\n')
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func readInt(r *bufio.Reader, prompt string, def, min, max int) int {
	for {
		s := readLine(r, prompt, fmt.Sprintf("%d", def))
		v, err := strconv.Atoi(s)
		if err != nil || v < min || v > max {
			fmt.Printf("请输入 [%d~%d] 的整数\n", min, max)
			continue
		}
		return v
	}
}
