package mylego_test

import (
	"os"
	"testing"

	"github.com/XMPlusDev/XMPlus/utility/mylego"
)

func TestLegoClient(t *testing.T) {
	_, err := mylego.New(&mylego.CertConfig{})
	if err != nil {
		t.Error(err)
	}
}

func TestLegoDNSCert(t *testing.T) {
	domain := os.Getenv("XMPLUS_ACME_TEST_DOMAIN")
	if domain == "" {
		t.Skip("requires an explicitly configured ACME test domain")
	}
	lego, err := mylego.New(&mylego.CertConfig{
		Provider: "alidns",
		Email:    os.Getenv("XMPLUS_ACME_TEST_EMAIL"),
		CertEnv: map[string]string{
			"ALICLOUD_ACCESS_KEY": os.Getenv("ALICLOUD_ACCESS_KEY"),
			"ALICLOUD_SECRET_KEY": os.Getenv("ALICLOUD_SECRET_KEY"),
		},
	},
	)
	if err != nil {
		t.Error(err)
	}

	certPath, keyPath, err := lego.DNSCert("dns", domain)
	if err != nil {
		t.Error(err)
	}
	t.Log(certPath)
	t.Log(keyPath)
}

func TestLegoHTTPCert(t *testing.T) {
	domain := os.Getenv("XMPLUS_ACME_TEST_DOMAIN")
	if domain == "" {
		t.Skip("requires an explicitly configured ACME test domain")
	}
	lego, err := mylego.New(&mylego.CertConfig{

		Email: os.Getenv("XMPLUS_ACME_TEST_EMAIL"),
	})
	if err != nil {
		t.Error(err)
	}

	certPath, keyPath, err := lego.HTTPCert("http", domain)
	if err != nil {
		t.Error(err)
	}
	t.Log(certPath)
	t.Log(keyPath)
}

func TestLegoRenewCert(t *testing.T) {
	domain := os.Getenv("XMPLUS_ACME_TEST_DOMAIN")
	if domain == "" {
		t.Skip("requires an explicitly configured ACME test domain")
	}
	lego, err := mylego.New(&mylego.CertConfig{
		Email:    os.Getenv("XMPLUS_ACME_TEST_EMAIL"),
		Provider: "alidns",
		CertEnv: map[string]string{
			"ALICLOUD_ACCESS_KEY": os.Getenv("ALICLOUD_ACCESS_KEY"),
			"ALICLOUD_SECRET_KEY": os.Getenv("ALICLOUD_SECRET_KEY"),
		},
	})
	if err != nil {
		t.Error(err)
	}

	certPath, keyPath, ok, err := lego.RenewCert("http", domain)
	if err != nil {
		t.Error(err)
	}
	t.Log(certPath)
	t.Log(keyPath)
	t.Log(ok)

	certPath, keyPath, ok, err = lego.RenewCert("dns", domain)
	if err != nil {
		t.Error(err)
	}
	t.Log(certPath)
	t.Log(keyPath)
	t.Log(ok)
}
