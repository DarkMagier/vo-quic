package identity

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strconv"
)

var (
	// 你可以换成自己实际要用的 OID
	oidVoqNumber      = asn1.ObjectIdentifier{1, 2, 3, 4, 1}
	oidVoqDisplayName = asn1.ObjectIdentifier{1, 2, 3, 4, 2}
	oidVoqOperator    = asn1.ObjectIdentifier{1, 2, 3, 4, 3}
	oidVoqLevel       = asn1.ObjectIdentifier{1, 2, 3, 4, 4}
)

type Identity struct {
	Number      string // VoQuic 号码=From
	DisplayName string
	Operator    string
	Level       int // 0~4
}

func ParseIdentity(cert *x509.Certificate) (*Identity, error) {
	id := &Identity{Level: 0}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidVoqNumber):
			id.Number = string(ext.Value)
		case ext.Id.Equal(oidVoqDisplayName):
			id.DisplayName = string(ext.Value)
		case ext.Id.Equal(oidVoqOperator):
			id.Operator = string(ext.Value)
		case ext.Id.Equal(oidVoqLevel):
			lvl, err := strconv.Atoi(string(ext.Value))
			if err == nil {
				id.Level = lvl
			}
		}
	}
	if id.Number == "" {
		return nil, errors.New("missing voquic-number in cert")
	}
	return id, nil
}
