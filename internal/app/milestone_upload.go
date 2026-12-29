package app

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/solodyagin/outgate-service-template/internal/handlers"
)

const milestoneUploadPath = "/upload"
const milestoneUploadLimit = 16 << 20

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
		count, err := io.Copy(digest, body)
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
