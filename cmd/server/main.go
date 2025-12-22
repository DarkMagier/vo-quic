// cmd/server/main.go
package main

import (
	"VoQuic/internal/server"
	"bufio"
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	fmt.Println("=== VoQuic 服务器启动器 (FR / MM / US + 漫游) ===")

	// 1. 列出 ca/ 下的子目录作为服务器名称（FR / MM / US）
	serverNames, err := listDirs("ca")
	if err != nil {
		log.Fatal("读取 ca 目录失败:", err)
	}
	if len(serverNames) == 0 {
		log.Fatal("ca/ 下没有任何服务器目录，请先用 gen_certs 为 FR/MM/US 生成证书。")
	}

	fmt.Println("可用服务器：")
	for i, name := range serverNames {
		fmt.Printf("  [%d] %s\n", i, name)
	}

	reader := bufio.NewReader(os.Stdin)
	idx := readInt(reader, "请选择要启动的服务器序号", 0, 0, len(serverNames)-1)
	serverName := serverNames[idx]
	fmt.Println("将启动服务器：", serverName)

	baseDir := filepath.Join("ca", serverName)
	caPath := filepath.Join(baseDir, "ca.pem")
	srvCertPath := filepath.Join(baseDir, "server.pem")
	srvKeyPath := filepath.Join(baseDir, "server.key")

	fmt.Println("使用服务器证书目录:", baseDir)
	fmt.Println("  CA:", caPath)
	fmt.Println("  Server Cert:", srvCertPath)
	fmt.Println("  Server Key:", srvKeyPath)

	// 2. 加载所有运营商的 CA，用于验证客户端证书（支持漫游）
	clientCAPool, err := buildGlobalCAPool("ca")
	if err != nil {
		log.Fatal("构建 Client CA 池失败:", err)
	}
	fmt.Println("已加载所有运营商的 CA，用于验证漫游用户。")

	// 3. 构造 TLS 配置（server 证书 + client CA 池）
	tlsConf, err := server.NewTLSConfig(srvCertPath, srvKeyPath, clientCAPool)
	if err != nil {
		log.Fatal("构造 TLS 配置失败:", err)
	}

	// 4. 监听地址
	addr := readLine(reader, "监听地址", ":4433")
	if addr == "" {
		addr = ":4433"
	}

	s := server.NewServer(addr, tlsConf)
	if err := s.ListenAndServe(context.Background()); err != nil {
		log.Fatal("服务器退出:", err)
	}
}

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

// 把 ca/<op>/ca.pem 全部塞到一个 CertPool 里
func buildGlobalCAPool(caRoot string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	ops, err := listDirs(caRoot)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, fmt.Errorf("no operators under %s", caRoot)
	}

	for _, op := range ops {
		path := filepath.Join(caRoot, op, "ca.pem")
		data, err := os.ReadFile(path)
		if err != nil {
			// 某个运营商缺失就跳过
			fmt.Printf("警告: 读取 CA 失败 %s: %v\n", path, err)
			continue
		}
		if !pool.AppendCertsFromPEM(data) {
			fmt.Printf("警告: 追加 CA 失败 %s\n", path)
			continue
		}
		fmt.Println("已加入信任 CA:", path)
	}

	return pool, nil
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

func readInt(r *bufio.Reader, prompt string, def int, min, max int) int {
	for {
		s := readLine(r, prompt, fmt.Sprintf("%d", def))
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
