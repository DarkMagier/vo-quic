package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"
)

//
// ────────────────────── VoQuic 身份扩展定义 ──────────────────────
//

// 你可以换成自己申请的一段私有 OID，这里用示例值
var (
	OIDVoqNumber      = asn1.ObjectIdentifier{1, 2, 3, 4, 1}
	OIDVoqDisplayName = asn1.ObjectIdentifier{1, 2, 3, 4, 2}
	OIDVoqOperator    = asn1.ObjectIdentifier{1, 2, 3, 4, 3}
	OIDVoqLevel       = asn1.ObjectIdentifier{1, 2, 3, 4, 4}
)

// VoQuic 身份信息（挂在证书扩展上的结构）
type Identity struct {
	Number      string // VoQuic 号码（From）
	DisplayName string // 显示名
	Operator    string // 运营商标识，比如 "CU" / "DT" / "SEA"
	Level       int    // 0~4 : L0~L4
}

// 生成 VoQuic 扩展字段，供 x509.Certificate 中使用
func BuildVoquicExtensions(id Identity) ([]pkix.Extension, error) {
	var exts []pkix.Extension

	// helper：统一 critical = false，避免 x509: unhandled critical extension
	mk := func(oid asn1.ObjectIdentifier, value interface{}) (pkix.Extension, error) {
		der, err := asn1.Marshal(value)
		if err != nil {
			return pkix.Extension{}, fmt.Errorf("marshal asn1: %w", err)
		}
		return pkix.Extension{
			Id:       oid,
			Critical: false, // ★ 一律 false
			Value:    der,
		}, nil
	}

	if id.Number != "" {
		ext, err := mk(OIDVoqNumber, id.Number)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	if id.DisplayName != "" {
		ext, err := mk(OIDVoqDisplayName, id.DisplayName)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	if id.Operator != "" {
		ext, err := mk(OIDVoqOperator, id.Operator)
		if err != nil {
			return nil, err
		}
		exts = append(exts, ext)
	}
	// Level 即使是 0 也写进去
	ext, err := mk(OIDVoqLevel, id.Level)
	if err != nil {
		return nil, err
	}
	exts = append(exts, ext)

	return exts, nil
}

// 从 x509.Certificate 解析 VoQuic 扩展字段
func FromCertificate(cert *x509.Certificate) (*Identity, error) {
	id := &Identity{Level: 0}

	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(OIDVoqNumber):
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err == nil {
				id.Number = s
			}
		case ext.Id.Equal(OIDVoqDisplayName):
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err == nil {
				id.DisplayName = s
			}
		case ext.Id.Equal(OIDVoqOperator):
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err == nil {
				id.Operator = s
			}
		case ext.Id.Equal(OIDVoqLevel):
			var lvlInt int
			if _, err := asn1.Unmarshal(ext.Value, &lvlInt); err == nil {
				id.Level = lvlInt
			} else {
				// 兼容用 string 存等级的情况
				var s string
				if _, err2 := asn1.Unmarshal(ext.Value, &s); err2 == nil {
					if v, err3 := strconv.Atoi(s); err3 == nil {
						id.Level = v
					}
				}
			}
		}
	}

	if id.Number == "" {
		return nil, errors.New("missing voquic-number in certificate")
	}
	return id, nil
}

//
// ────────────────────── 密钥 & CA & 证书签发 ──────────────────────
//

// 生成一对 RSA 密钥，用于 demo
func generateKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

// 生成自签 Root CA 证书
func GenerateRootCA(commonName string, validYears int) (*x509.Certificate, *rsa.PrivateKey, []byte, []byte, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"VoQuic Root CA"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(validYears, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		MaxPathLenZero:        false,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return cert, priv, certPEM, keyPEM, nil
}

// 生成一个“运营商 CA”证书（自签）
// 和 GenerateRootCA 类似，你可以理解为：某个运营商自己的中间 CA
func GenerateOperatorCA(commonName string, validYears int) (*x509.Certificate, *rsa.PrivateKey, []byte, []byte, error) {
	priv, err := generateKey()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"VoQuic Operator CA"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(validYears, 0, 0),
		IsCA:                  true, // ★ 这里必须是 true，才是真正的 CA
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return cert, priv, certPEM, keyPEM, nil
}

// 用 Root CA / Operator CA 签发一个 VoQuic 终端证书（可用作 server 或 client）
func IssueVoquicCert(
	caCert *x509.Certificate,
	caKey *rsa.PrivateKey,
	commonName string,
	id Identity,
	isServer bool,
	validYears int,
) (*x509.Certificate, *rsa.PrivateKey, []byte, []byte, error) {

	priv, err := generateKey()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, nil, nil, err
	}

	exts, err := BuildVoquicExtensions(id)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	ku := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"VoQuic Entity"},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(validYears, 0, 0),
		KeyUsage:    ku,
		ExtKeyUsage: eku,

		BasicConstraintsValid: true,
		IsCA:                  false,

		ExtraExtensions: exts,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return cert, priv, certPEM, keyPEM, nil
}
