package specs

import (
	"golang.org/x/oauth2"
)

type oauth2Config = oauth2.Config

func newOAuthConfig(tokenURL string) *oauth2.Config {
	return &oauth2.Config{ClientID: "cid", ClientSecret: "csecret", Endpoint: oauth2.Endpoint{TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams}}
}
