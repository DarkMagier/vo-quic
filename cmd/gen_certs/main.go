package main

import (
	"VoQuic/internal/certs"
	"bufio"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func writeFile(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		panic(err)
	}
}

func readLine(r *bufio.Reader, prompt string, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", prompt, def)
	} else {
		fmt.Printf("%s: ", prompt)
	}
	text, err := r.ReadString('\n')
	if err != nil {
		panic(err)
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return def
	}
	return text
}

func readInt(r *bufio.Reader, prompt string, def int) int {
	for {
		s := readLine(r, prompt, fmt.Sprintf("%d", def))
		v, err := strconv.Atoi(s)
		if err != nil {
			fmt.Println("请输入整数。")
			continue
		}
		return v
	}
}

func readYesNo(r *bufio.Reader, prompt string, def bool) bool {
	defStr := "y"
	if !def {
		defStr = "n"
	}
	for {
		s := strings.ToLower(readLine(r, prompt+" (y/n)", defStr))
		if s == "y" || s == "yes" {
			return true
		}
		if s == "n" || s == "no" {
			return false
		}
		fmt.Println("请输入 y 或 n。")
	}
}

// 列出某个目录下所有子目录名
func listDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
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

// 从 ca/<op>/ca.pem + ca/<op>/ca.key 载入已有 CA
func loadExistingCA(baseDir string) (*x509.Certificate, *rsa.PrivateKey, error) {
	certPath := filepath.Join(baseDir, "ca.pem")
	keyPath := filepath.Join(baseDir, "ca.key")

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 CA 证书失败: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 CA 私钥失败: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, nil, fmt.Errorf("解析 CA 证书 PEM 失败")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("解析 x509 证书失败: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, fmt.Errorf("解析 CA 私钥 PEM 失败")
	}
	privKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("解析 RSA 私钥失败: %w", err)
	}

	return cert, privKey, nil
}

// 找到 ca/<op>/client 下面已有的最大序号，用于新增用户时继续往后编号
func findNextClientIndex(clientBaseDir, operatorID string) int {
	dirs, err := listDirs(clientBaseDir)
	if err != nil {
		// 没有 client 目录，当成 0
		return 0
	}
	prefix := strings.ToLower(operatorID) + "_"
	maxIdx := 0
	for _, d := range dirs {
		if strings.HasPrefix(d, prefix) {
			suffix := strings.TrimPrefix(d, prefix)
			if v, err := strconv.Atoi(suffix); err == nil && v > maxIdx {
				maxIdx = v
			}
		}
	}
	return maxIdx
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("=== VoQuic 证书生成工具 ===")
	fmt.Println("  1) 新建运营商（生成 CA + 服务器 + 用户）")
	fmt.Println("  2) 在已有运营商下新增用户证书")
	mode := readInt(reader, "请选择模式 (1/2)", 1)

	switch mode {
	case 1:
		runCreateOperator(reader)
	case 2:
		runAddUsers(reader)
	default:
		fmt.Println("无效选择。")
	}
}

// 模式 1：新建运营商（你的原始逻辑）
func runCreateOperator(reader *bufio.Reader) {
	fmt.Println("\n>>> 模式 1：新建运营商")

	// 运营商 / 平台基本信息
	operatorID := readLine(reader, "运营商 ID:", "FR")
	caCommonName := readLine(reader, "CA CommonName", operatorID+"-VoQuic-CA")
	baseDir := readLine(reader, "输出目录前缀", "ca/"+strings.ToLower(operatorID))

	years := readInt(reader, "CA 证书有效年限", 10)

	// 1. 生成运营商 CA
	caCert, caKey, caPEM, caKeyPEM, err := certs.GenerateOperatorCA(caCommonName, years)
	if err != nil {
		panic(err)
	}
	caPemPath := filepath.Join(baseDir, "ca.pem")
	caKeyPath := filepath.Join(baseDir, "ca.key")
	writeFile(caPemPath, caPEM)
	writeFile(caKeyPath, caKeyPEM)
	fmt.Println("已生成运营商 CA：", caPemPath, caKeyPath)

	// 2. 是否生成一个服务器证书
	if readYesNo(reader, "是否生成一个 VoQuic 服务器证书", true) {
		serverCN := readLine(reader, "服务器证书 CommonName", strings.ToLower(operatorID)+"-voquic-server")
		serverNumber := readLine(reader, "服务器绑定的 VoQuic 号码（可以是保留号）", "+8-800-00000000")
		serverDisplay := readLine(reader, "服务器显示名", operatorID+" VoQuic Core")
		serverLevel := readInt(reader, "服务器身份等级 L0-L4", 3)

		serverId := certs.Identity{
			Number:      serverNumber,
			DisplayName: serverDisplay,
			Operator:    operatorID,
			Level:       serverLevel,
		}
		_, _, srvPEM, srvKeyPEM, err := certs.IssueVoquicCert(
			caCert, caKey,
			serverCN,
			serverId,
			true, // isServer
			5,    // 有效期 5 年
		)
		if err != nil {
			panic(err)
		}
		srvPemPath := filepath.Join(baseDir, "server.pem")
		srvKeyPath := filepath.Join(baseDir, "server.key")
		writeFile(srvPemPath, srvPEM)
		writeFile(srvKeyPath, srvKeyPEM)
		fmt.Println("已生成服务器证书：", srvPemPath, srvKeyPath)
	}

	// 3. 生成多个用户证书
	clientCount := readInt(reader, "需要生成多少个用户证书", 1)
	for i := 0; i < clientCount; i++ {
		fmt.Printf("\n--- 用户证书 #%d ---\n", i+1)
		defCN := fmt.Sprintf("%s-client-%d", strings.ToLower(operatorID), i+1)
		commonName := readLine(reader, "用户证书 CommonName", defCN)
		number := readLine(reader, "用户 VoQuic 号码", fmt.Sprintf("+8-810-1234567%d", i))
		display := readLine(reader, "用户显示名", "User "+strconv.Itoa(i+1))
		level := readInt(reader, "用户身份等级 L0-L4", 1)

		userId := certs.Identity{
			Number:      number,
			DisplayName: display,
			Operator:    operatorID,
			Level:       level,
		}
		_, _, cliPEM, cliKeyPEM, err := certs.IssueVoquicCert(
			caCert, caKey,
			commonName,
			userId,
			false, // client
			3,     // 有效期 3 年
		)
		if err != nil {
			panic(err)
		}

		cliDir := filepath.Join(baseDir, "client", fmt.Sprintf("%s_%d", strings.ToLower(operatorID), i+1))
		pemPath := filepath.Join(cliDir, "client.pem")
		keyPath := filepath.Join(cliDir, "client.key")
		writeFile(pemPath, cliPEM)
		writeFile(keyPath, cliKeyPEM)

		fmt.Println("已生成用户证书：", pemPath, keyPath)
	}

	fmt.Println("\n全部完成 ✅")
}

// 模式 2：在已有运营商下新增用户
func runAddUsers(reader *bufio.Reader) {
	fmt.Println("\n>>> 模式 2：在已有运营商下新增用户")

	// 列出 ca/ 下所有运营商目录，方便选择
	ops, err := listDirs("ca")
	if err != nil {
		fmt.Println("读取 ca/ 失败:", err)
		return
	}
	if len(ops) == 0 {
		fmt.Println("当前还没有任何运营商目录，请先用模式 1 创建。")
		return
	}

	fmt.Println("已有运营商：")
	for i, op := range ops {
		fmt.Printf("  [%d] %s\n", i, op)
	}
	idx := readInt(reader, "选择运营商序号", 0)
	if idx < 0 || idx >= len(ops) {
		fmt.Println("序号超出范围")
		return
	}
	operatorID := ops[idx]
	baseDir := filepath.Join("ca", operatorID)
	fmt.Println("选择运营商:", operatorID, " 基础目录:", baseDir)

	// 加载已有 CA
	caCert, caKey, err := loadExistingCA(baseDir)
	if err != nil {
		fmt.Println("加载 CA 失败:", err)
		return
	}

	// 找到 client 目录已有的最大序号，新增用户从下一个编号开始
	clientBaseDir := filepath.Join(baseDir, "client")
	startIdx := findNextClientIndex(clientBaseDir, operatorID)
	fmt.Printf("当前已有用户数量（按目录计数）≈ %d，从 #%d 开始新增。\n", startIdx, startIdx+1)

	clientCount := readInt(reader, "需要新增多少个用户证书", 1)
	for i := 0; i < clientCount; i++ {
		n := startIdx + i + 1
		fmt.Printf("\n--- 新增用户证书 #%d ---\n", n)

		defCN := fmt.Sprintf("%s-client-%d", strings.ToLower(operatorID), n)
		commonName := readLine(reader, "用户证书 CommonName", defCN)

		defNumber := fmt.Sprintf("+8-810-12345%03d", n)
		number := readLine(reader, "用户 VoQuic 号码", defNumber)

		display := readLine(reader, "用户显示名", fmt.Sprintf("%s User %d", operatorID, n))
		level := readInt(reader, "用户身份等级 L0-L4", 1)

		userId := certs.Identity{
			Number:      number,
			DisplayName: display,
			Operator:    operatorID,
			Level:       level,
		}
		_, _, cliPEM, cliKeyPEM, err := certs.IssueVoquicCert(
			caCert, caKey,
			commonName,
			userId,
			false, // client
			3,     // 有效期 3 年
		)
		if err != nil {
			fmt.Println("签发用户证书失败:", err)
			continue
		}

		cliDir := filepath.Join(clientBaseDir, fmt.Sprintf("%s_%d", strings.ToLower(operatorID), n))
		pemPath := filepath.Join(cliDir, "client.pem")
		keyPath := filepath.Join(cliDir, "client.key")
		writeFile(pemPath, cliPEM)
		writeFile(keyPath, cliKeyPEM)

		fmt.Println("已新增用户证书：", pemPath, keyPath)
	}

	fmt.Println("\n新增用户完成 ✅")
}
