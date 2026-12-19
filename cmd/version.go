package cmd

import (
	"fmt"
	"github.com/XMPlusDev/XMPlus/internal/release"

	"github.com/spf13/cobra"
)

var (
	version  = release.Tag + "+xray26.11.9"
	codename = "XMPlus "
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print current version of XMPlus",
		Run: func(cmd *cobra.Command, args []string) {
			showVersion()
		},
	})
}

func showVersion() {
	fmt.Printf("%s %s \n", codename, version)
}
