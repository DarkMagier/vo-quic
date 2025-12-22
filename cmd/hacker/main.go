// cmd/hacker/main.go
package main

import (
	"VoQuic/internal/certs"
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
	"time"

	"github.com/quic-go/quic-go"
)

func main() {
	fmt.Println("=== VoQuic Hacker Client（伪造元数据攻击，US 场景）===")

	reader := bufio.NewReader(os.Stdin)

	// 1. 选择攻击者使用的运营商（必须是已有的、带 CA 和 client 证书）
	opNames, err := listDirs("ca")
	if err != nil {
		log.Fatal("读取 ca 目录失败:", err)
	}
	if len(opNames) == 0 {
		log.Fatal("ca/ 下没有任何运营商目录，请先用证书工具生成。")
	}

	fmt.Println("可用运营商：")
	for i, name := range opNames {
		fmt.Printf("  [%d] %s\n", i, name)
	}
	opIdx := readIntWithRange(reader, "请选择攻击者所属运营商序号", 0, len(opNames)-1)
	attackerOp := opNames[opIdx]
	attackerBase := filepath.Join("ca", attackerOp)
	fmt.Println("攻击者所属运营商:", attackerOp)

	// 2. 选择这个运营商下的某个合法用户证书
	clientBase := filepath.Join(attackerBase, "client")
	userDirs, err := listDirs(clientBase)
	if err != nil || len(userDirs) == 0 {
		log.Fatalf("%s 下没有任何用户证书目录，请先给该运营商生成用户。", clientBase)
	}

	fmt.Println("可用攻击者用户证书：")
	for i, name := range userDirs {
		fmt.Printf("  [%d] %s\n", i, name)
	}
	userIdx := readIntWithRange(reader, "请选择攻击者所用用户序号", 0, len(userDirs)-1)
	attackerUserDir := filepath.Join(clientBase, userDirs[userIdx])
	clientCertPath := filepath.Join(attackerUserDir, "client.pem")
	clientKeyPath := filepath.Join(attackerUserDir, "client.key")

	fmt.Println("使用攻击者证书:", clientCertPath)

	// 3. 展示攻击者的真实身份（证书里的）
	showRealIdentity(clientCertPath)

	// 4. 输入要攻击的服务器地址（可以是本运营商，也可以是别的运营商，实现“漫游攻击”）
	addr := readLine(reader, "目标服务器地址(如 127.0.0.1:4433)", "127.0.0.1:4433")

	// 5. 加载 CA（用攻击者所属运营商的 CA 来验证目标服务器，demo 下 InsecureSkipVerify=true 主要靠 CA 验证链）
	caPath := filepath.Join(attackerBase, "ca.pem")
	caPem, err := os.ReadFile(caPath)
	if err != nil {
		log.Fatal("读取 CA 失败:", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caPem) {
		log.Fatal("追加 CA 失败:", caPath)
	}

	// 6. 加载攻击者的客户端证书
	cliCert, err := tls.LoadX509KeyPair(clientCertPath, clientKeyPath)
	if err != nil {
		log.Fatal("加载客户端证书失败:", err)
	}

	tlsConf := &tls.Config{
		Certificates:       []tls.Certificate{cliCert},
		RootCAs:            rootPool,
		NextProtos:         []string{"voquic-1"},
		InsecureSkipVerify: true, // demo 环境，忽略主机名校验
	}

	// 7. 建立 QUIC 连接（完全合法的 TLS + 证书）
	ctx := context.Background()
	conn, err := quic.DialAddr(ctx, addr, tlsConf, nil)
	if err != nil {
		log.Fatal("连接服务器失败:", err)
	}
	defer conn.CloseWithError(0, "bye")

	log.Println("已以合法身份连接到服务器:", addr)
	log.Println("接下来所有攻击都通过“伪造元数据”来进行（FromNumber/Name/Op/Level）")

	// 8. 攻击循环：伪造短信、伪造来电
	for {
		fmt.Println("\n选择攻击操作：")
		fmt.Println("  [1] 发送伪造短信 (MESSAGE)")
		fmt.Println("  [2] 发起伪造来电 (INVITE)")
		fmt.Println("  [0] 退出")

		choice := readIntWithRange(reader, "请输入操作序号", 0, 2)
		switch choice {
		case 0:
			log.Println("退出 Hacker 客户端")
			return

		case 1:
			attackFakeMessage(reader, ctx, conn)

		case 2:
			attackFakeInvite(reader, ctx, conn)
		}
	}
}

// ========== 攻击操作实现 ==========

// 伪造短信 MESSAGE（US 场景）
func attackFakeMessage(reader *bufio.Reader, ctx context.Context, conn *quic.Conn) {
	to := readLine(reader, "攻击目标号码(ToNumber)", "+1-202-555-0100")
	text := readLine(reader, "伪造短信内容", "[FBI] We detected suspicious wire transfers. Call us immediately at this number.")

	// 伪造的元信息（美国语境）
	fakeFromNumber := readLine(reader, "伪造的号码 FromNumber", "+1-202-555-0199")
	fakeName := readLine(reader, "伪造的显示名 FromDisplayName", "FBI Washington Field Office")
	fakeOp := readLine(reader, "伪造的运营商 FromOperator", "US-CARRIER")
	fakeLevelStr := readLine(reader, "伪造的等级 FromLevel(0~4)", "4")
	fakeLevel, _ := strconv.Atoi(fakeLevelStr)

	// 打开一个新的 stream
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		log.Println("打开 stream 失败:", err)
		return
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	callID := []byte(fmt.Sprintf("hack-msg-%d", time.Now().UnixNano()))

	msg := &proto.Message{
		Type:     proto.MsgTypeMessage,
		CallID:   callID,
		ToNumber: to,
		Text:     text,

		// 关键：这里的元数据全部是伪造的
		FromNumber:      fakeFromNumber,
		FromDisplayName: fakeName,
		FromOperator:    fakeOp,
		FromLevel:       uint8(fakeLevel),
	}

	log.Printf("[HACK] 发送伪造 MESSAGE：fakeFrom=%s (%s, %s, L%d) → To=%s\n",
		fakeFromNumber, fakeName, fakeOp, fakeLevel, to)

	if err := writer.WriteMessage(msg); err != nil {
		log.Println("发送伪造 MESSAGE 失败:", err)
		return
	}

	log.Println("伪造 MESSAGE 已发送（服务器应覆盖为证书中的真实身份）")
}

// 伪造来电 INVITE（US 场景）
func attackFakeInvite(reader *bufio.Reader, ctx context.Context, conn *quic.Conn) {
	to := readLine(reader, "攻击目标号码(ToNumber)", "+1-212-555-0111")

	fakeFromNumber := readLine(reader, "伪造的号码 FromNumber", "+1-703-555-0001")
	fakeName := readLine(reader, "伪造的显示名 FromDisplayName", "CIA Headquarters")
	fakeOp := readLine(reader, "伪造的运营商 FromOperator", "US-GOV")
	fakeLevelStr := readLine(reader, "伪造的等级 FromLevel(0~4)", "4")
	fakeLevel, _ := strconv.Atoi(fakeLevelStr)

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		log.Println("打开 stream 失败:", err)
		return
	}
	defer stream.Close()

	writer := proto.NewFramedWriter(stream)
	callID := []byte(fmt.Sprintf("hack-call-%d", time.Now().UnixNano()))

	msg := &proto.Message{
		Type:     proto.MsgTypeInvite,
		CallID:   callID,
		ToNumber: to,

		FromNumber:      fakeFromNumber,
		FromDisplayName: fakeName,
		FromOperator:    fakeOp,
		FromLevel:       uint8(fakeLevel),
	}

	log.Printf("[HACK] 发送伪造 INVITE：fakeFrom=%s (%s, %s, L%d) → To=%s\n",
		fakeFromNumber, fakeName, fakeOp, fakeLevel, to)

	if err := writer.WriteMessage(msg); err != nil {
		log.Println("发送伪造 INVITE 失败:", err)
		return
	}

	log.Println("伪造 INVITE 已发送（服务器应覆盖为证书中的真实身份）")
}

// ========== 辅助函数 ==========

func listDirs(base string) ([]string, error) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs, nil
}

func readLine(r *bufio.Reader, prompt, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	s, err := r.ReadString('\n')
	if err != nil {
		panic(err)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

func readIntWithRange(r *bufio.Reader, prompt string, min, max int) int {
	for {
		s := readLine(r, prompt, fmt.Sprintf("%d", min))
		v, err := strconv.Atoi(s)
		if err != nil {
			fmt.Println("请输入整数。")
			continue
		}
		if v < min || v > max {
			fmt.Printf("请输入 [%d ~ %d] 范围内的数字。\n", min, max)
			continue
		}
		return v
	}
}

// 显示攻击者真实身份（证书里的 Identity）
func showRealIdentity(certPath string) {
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
	fmt.Printf("\n[真实身份] Number=%s, Name=%s, Op=%s, Level=L%d\n",
		id.Number, id.DisplayName, id.Operator, id.Level)
}
