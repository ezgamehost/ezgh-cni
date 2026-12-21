package ipamd

import (
	"context"
	"net/http"
)

// The guest socket has separate routes. A normal ipamd can never satisfy a
// guest request or accidentally hand it an address from a delegated prefix.
const GuestSocket = Dir + "/guest.sock"

type GuestRequest struct {
	AddRequest
	PodUID string `json:"podUid"`
}

type GuestResponse struct {
	AddResponse
	PodMAC string `json:"podMac"`
}

func (c Client) Guest(ctx context.Context, operation string, req GuestRequest) (GuestResponse, error) {
	var out GuestResponse
	return out, c.call(ctx, http.MethodPost, "/v1/guest/"+operation, req, &out)
}
