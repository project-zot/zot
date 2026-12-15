package api

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/didip/tollbooth/v7"
	"github.com/gorilla/mux"

	"zotregistry.dev/zot/v2/pkg/api/config"
	"zotregistry.dev/zot/v2/pkg/extensions/monitoring"
	"zotregistry.dev/zot/v2/pkg/log"
	reqCtx "zotregistry.dev/zot/v2/pkg/requestcontext"
)

type statusWriter struct {
	http.ResponseWriter

	status int
	length int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}

	n, err := w.ResponseWriter.Write(b)
	w.length += n

	return n, err
}

// ReadFrom lets net/http copy file data with sendfile instead of through Write.
func (w *statusWriter) ReadFrom(source io.Reader) (int64, error) {
	readerFrom, ok := w.ResponseWriter.(io.ReaderFrom)
	if !ok {
		// Hide ReadFrom to prevent recursion. Write counts the copied bytes.
		return io.Copy(struct{ io.Writer }{w}, source)
	}

	written, err := readerFrom.ReadFrom(source)
	w.length += int(written)
	// net/http can commit 200 before rejecting every byte with ErrContentLength.
	if w.status == 0 && (written > 0 || errors.Is(err, http.ErrContentLength)) {
		w.status = http.StatusOK
	}

	return written, err
}

// Unwrap lets http.ResponseController reach the wrapped writer's Flush and deadline controls.
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// RateLimiter limits handling of incoming requests.
func RateLimiter(ctlr *Controller, rate int) mux.MiddlewareFunc {
	ctlr.Log.Info().Int("rate", rate).Msg("ratelimiter enabled")

	limiter := tollbooth.NewLimiter(float64(rate), nil)
	limiter.SetMessage(http.StatusText(http.StatusTooManyRequests)).
		SetStatusCode(http.StatusTooManyRequests).
		SetOnLimitReached(nil)

	return func(next http.Handler) http.Handler {
		return tollbooth.LimitHandler(limiter, next)
	}
}

// MethodRateLimiter limits handling of incoming requests.
func MethodRateLimiter(ctlr *Controller, method string, rate int) mux.MiddlewareFunc {
	ctlr.Log.Info().Str("method", method).Int("rate", rate).Msg("per-method ratelimiter enabled")

	limiter := tollbooth.NewLimiter(float64(rate), nil)
	limiter.SetMethods([]string{method}).
		SetMessage(http.StatusText(http.StatusTooManyRequests)).
		SetStatusCode(http.StatusTooManyRequests).
		SetOnLimitReached(nil)

	return func(next http.Handler) http.Handler {
		return tollbooth.LimitHandler(limiter, next)
	}
}

// SessionLogger logs session details.
func SessionLogger(ctlr *Controller) mux.MiddlewareFunc {
	logger := ctlr.Log.With().Str("module", "http").Logger()

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			// Start timer
			start := time.Now()
			path := request.URL.Path
			raw := request.URL.RawQuery

			stwr := statusWriter{ResponseWriter: response}

			// Process request
			next.ServeHTTP(&stwr, request)

			// Stop timer
			end := time.Now()
			elapsed := end.Sub(start)
			latency := elapsed.Truncate(time.Second)

			clientIP := request.RemoteAddr
			method := request.Method
			headers := map[string][]string{}
			log := logger.Info() //nolint: zerologlint // false positive, the Msg call is below

			for key, value := range request.Header {
				// Credentials (Authorization, session/OIDC cookies, proxy creds) must
				// never reach the log. Keep the key so its presence is still visible.
				// A Zot API key or wrapped credential is masked under any header name,
				// matching what the token exchange refuses to forward.
				if config.IsSensitiveKey(key) || slices.ContainsFunc(value, isLocalCredentialValue) {
					value = []string{config.RedactedValue}
				}

				headers[key] = value
			}

			if userAc, err := reqCtx.UserAcFromContext(request.Context()); err == nil {
				if username := userAc.GetUsername(); username != "" {
					log = log.Str("username", username)
				}
			}

			statusCode := stwr.status
			bodySize := stwr.length

			if raw != "" {
				path = path + "?" + redactLogQuery(raw)
			}

			if path != "/metrics" {
				// In order to test metrics feture,the instrumentation related to node exporter
				// should be handled by node exporter itself (ex: latency)
				monitoring.IncHTTPConnRequests(ctlr.Metrics, method, strconv.Itoa(statusCode))
				monitoring.ObserveHTTPRepoLatency(ctlr.Metrics, path, latency)     // summary
				monitoring.ObserveHTTPMethodLatency(ctlr.Metrics, method, latency) // histogram

				// A preflight request succeeds without authentication for any repository name, so it is not recorded.
				// The OTel histogram needs subsecond precision, so it gets the elapsed time.
				if method != http.MethodOptions {
					monitoring.ObserveRepoRequestDuration(ctlr.Metrics, metricRepoName(request), statusCode, elapsed)
				}
			}

			log.Str("component", "session").
				Str("clientIP", clientIP).
				Str("method", method).
				Str("path", path).
				Int("statusCode", statusCode).
				Str("latency", latency.String()).
				Int("bodySize", bodySize).
				Interface("headers", headers).
				Msg("HTTP API")
		})
	}
}

func SessionAuditLogger(audit *log.Logger) mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			path := request.URL.Path
			raw := request.URL.RawQuery

			statusWr := statusWriter{ResponseWriter: response}

			// Process request
			next.ServeHTTP(&statusWr, request)

			clientIP := request.RemoteAddr
			method := request.Method
			subject := "anonymous"
			if userAc, err := reqCtx.UserAcFromContext(request.Context()); err == nil {
				if username := userAc.GetUsername(); username != "" {
					subject = username
				}
			}

			statusCode := statusWr.status

			if raw != "" {
				path = path + "?" + redactLogQuery(raw)
			}

			if (method == http.MethodPost || method == http.MethodPut ||
				method == http.MethodPatch || method == http.MethodDelete) &&
				(statusCode == http.StatusOK || statusCode == http.StatusCreated || statusCode == http.StatusAccepted) {
				audit.Info().
					Str("component", "session").
					Str("clientIP", clientIP).
					Str("subject", subject).
					Str("action", method).
					Str("object", path).
					Int("status", statusCode).
					Msg("HTTP API Audit")
			}
		})
	}
}

// redactLogQuery masks the query parameters of a logged request path that carry credentials: a
// sensitive parameter name (password, token, ...) or a Zot API key or wrapped credential as the
// value. Parameter order and the other parameters are kept.
func redactLogQuery(rawQuery string) string {
	params := strings.Split(rawQuery, "&")

	for idx, param := range params {
		name, value, _ := strings.Cut(param, "=")

		unescapedName, err := url.QueryUnescape(name)
		if err != nil {
			unescapedName = name
		}

		unescapedValue, err := url.QueryUnescape(value)
		if err != nil {
			unescapedValue = value
		}

		if config.IsSensitiveKey(unescapedName) || isLocalCredentialValue(unescapedValue) {
			params[idx] = name + "=" + config.RedactedValue
		}
	}

	return strings.Join(params, "&")
}
