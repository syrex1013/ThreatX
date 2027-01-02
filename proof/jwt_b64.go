package proof

import "encoding/base64"

func base64RawURLDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
func base64RawURLEncode(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }
