// Command peerward signs, verifies, audits and pins A2A Agent Cards.
package main

import (
	"os"

	"github.com/BreaktroughF1/peerward/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}))
}
