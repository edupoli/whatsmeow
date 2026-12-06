package mobileauth

import "fmt"

// APIError is a non-2xx reply or a transport failure with a mapped HTTP status.
type APIError struct {
	StatusCode int
	Path       string
	Body       string
	Err        error
}

func (e *APIError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("mobileauth %s: %v", e.Path, e.Err)
	}
	if e.Body != "" {
		return fmt.Sprintf("mobileauth %s: HTTP %d: %s", e.Path, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("mobileauth %s: HTTP %d", e.Path, e.StatusCode)
}

func (e *APIError) Unwrap() error { return e.Err }

func statusFromHTTP(code int) int {
	switch code {
	case 400, 401, 403, 404, 408, 410, 413, 429:
		return code
	default:
		if code >= 500 {
			return 502
		}
		return 502
	}
}

// Reasons that end a /code request without retrying.
func isCooldownReason(reason, status string) bool {
	for _, candidate := range []string{reason, status} {
		switch candidate {
		case "too_recent", "too_many", "too_many_guesses", "too_many_all_methods":
			return true
		}
	}
	return false
}

func isSuccessStatus(status string) bool {
	return status == "ok" || status == "sent" || status == "verified"
}

func isNoRoutes(reason, status string) bool {
	return reason == "no_routes" || status == "no_routes"
}
