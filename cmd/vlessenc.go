package cmd

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/spf13/cobra"
)

func init() {
	cmd := &cobra.Command{Use: "vlessenc", Short: "Generate a local VLESS key pair. Keep decryption private.", Args: cobra.NoArgs}
	pq := cmd.Flags().Bool("mlkem", false, "Use ML-KEM-768 authentication")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		var secret, public []byte
		if *pq {
			k, err := mlkem.GenerateKey768()
			if err != nil {
				return err
			}
			secret, public = k.Bytes(), k.EncapsulationKey().Bytes()
		} else {
			k, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			secret, public = k.Bytes(), k.PublicKey().Bytes()
		}
		encode := base64.RawURLEncoding.EncodeToString
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "VLESSDecryption: \"mlkem768x25519plus.native.600s.%s\"\n\"encryption\": \"mlkem768x25519plus.native.0rtt.%s\"\n", encode(secret), encode(public))
		return err
	}
	rootCmd.AddCommand(cmd)
}
