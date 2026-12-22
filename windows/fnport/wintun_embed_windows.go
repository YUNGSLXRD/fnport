//go:build wintun_embed

package main

import _ "embed"

//go:embed wintun_amd64.dll
var wintunPayload []byte

func init() {
	embeddedWintun = wintunPayload
}
