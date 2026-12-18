package pudns

import "embed"

// DefaultAssets contains the built-in default configuration and China domain
// lists used when pudns is started without -config.
//
//go:embed conf/default.hcl conf/accelerated-domains.china.raw.txt conf/apple.china.raw.txt conf/google.china.raw.txt
var DefaultAssets embed.FS

const DefaultConfigName = "conf/default.hcl"

// DefaultConfig returns the embedded default HCL configuration.
func DefaultConfig() ([]byte, error) {
	return DefaultAssets.ReadFile(DefaultConfigName)
}
