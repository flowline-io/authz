package specs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
)

func checkSig(secret string, h http.Header, body []byte) error {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h.Get("X-AppCenter-Event-Time") + "." + h.Get("X-AppCenter-Event-ID") + "."))
	mac.Write(body)
	if "sha256="+hex.EncodeToString(mac.Sum(nil)) != h.Get("X-AppCenter-Signature") {
		return errors.New("bad signature")
	}
	return nil
}
