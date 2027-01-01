package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"

	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

const milestoneUploadPath = "/upload"
const milestoneUploadLimit = 16 << 20
const milestoneUploadCheckpoint = 256 << 10
const milestoneUploadMaxActive = 32

// The loopback upload route streams the payload into a digest. Its receipt
// identifies the replica that actually consumed the HTTP request.
func (c TunnelConfig) applicationHandler(ready func() bool) http.Handler {
	app := handlers.NewWithAccess(ready, c.access)
	if c.uploadInstance == "" {
		return app
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+milestoneUploadPath, func(w http.ResponseWriter, r *http.Request) {
		body := http.MaxBytesReader(w, r.Body, milestoneUploadLimit)
		defer body.Close()
		digest := sha256.New()
		var count int64
		var err error
		// A synthetic token lets the loopback acceptance test count dispatches,
		// including retries that arrive without a readable body.
		token := r.Header.Get("X-Demo-Upload-Probe")
		if len(token) == 32 {
			if _, decodeErr := hex.DecodeString(token); decodeErr == nil {
				log.Printf("demo upload %s entered", token)
				count, err = io.CopyN(digest, body, milestoneUploadCheckpoint)
				if err == nil {
					log.Printf("demo upload %s consumed %d", token, count)
				} else if err == io.EOF {
					err = nil
				}
			}
		}
		if err == nil {
			var rest int64
			rest, err = io.Copy(digest, body)
			count += rest
		}
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "upload exceeds limit", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "upload interrupted", http.StatusBadRequest)
			}
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "%s %d %x\n", c.uploadInstance, count, digest.Sum(nil))
	})
	mux.Handle("/", app)
	return mux
}
