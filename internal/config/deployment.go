package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

// ErrDeployment never includes environment values, URLs or secret file paths.
var ErrDeployment = errors.New("service: invalid deployment configuration")

// Deployment is a validated startup snapshot, not security authority. Loading it
// performs no file access, DNS, credential acquisition or network operations.
// SecurityConfig is only a reference; its trust, ACL and contents still need
// verification by the deployment bootstrap before creating a tunnel.
type Deployment struct {
	gatewayAddress, serviceGatewayURL, securityConfig string
	register                                          v1.Register
}

func (d Deployment) GatewayAddress() string    { return d.gatewayAddress }
func (d Deployment) ServiceGatewayURL() string { return d.serviceGatewayURL }
func (d Deployment) SecurityConfig() string    { return d.securityConfig }

// Register returns a detached copy. Deployment settings cannot confer readiness
// or introduce a credential generation; the SDK sets those from trusted state.
func (d Deployment) Register() (v1.Register, error) {
	b, err := json.Marshal(d.register)
	if err != nil {
		return v1.Register{}, ErrDeployment
	}
	r, err := v1.DecodeRegister(b)
	if err != nil {
		return v1.Register{}, ErrDeployment
	}
	return r, nil
}

// LoadDeployment reads the production QUIC profile separately from Load, which
// continues to reject unavailable CLI modes. Empty SERVICE_MODE means production.
// Settings must be exact; whitespace and paths are never silently normalized.
func LoadDeployment(getenv func(string) string) (Deployment, error) {
	bad := func(field string) (Deployment, error) {
		return Deployment{}, fmt.Errorf("%w: %s", ErrDeployment, field)
	}
	if getenv == nil {
		return bad("environment")
	}
	mode := getenv("SERVICE_MODE")
	if mode != "" && mode != string(Production) {
		return bad("SERVICE_MODE")
	}
	names := []string{"OUTGATE_GATEWAY_ADDR", "OUTGATE_SERVICE_GATEWAY_URL", "OUTGATE_SERVICE_ID", "OUTGATE_INSTANCE_ID", "OUTGATE_SERVICE_VERSION", "OUTGATE_TRANSPORT", "OUTGATE_SERVICE_PATHS", "OUTGATE_MOUNTS", "OUTGATE_SECURITY_CONFIG"}
	values := make(map[string]string, len(names))
	for _, name := range names {
		value := getenv(name)
		// Bounds precede splitting and JSON decoding. Mounts are optional; an
		// explicitly supplied empty object is rejected by the wire validator.
		limit := 4096
		if name == "OUTGATE_SERVICE_PATHS" || name == "OUTGATE_MOUNTS" {
			limit = 32768
		}
		if len(value) > limit || !utf8.ValidString(value) || (name != "OUTGATE_MOUNTS" && strings.ContainsFunc(value, unicode.IsControl)) || (value == "" && name != "OUTGATE_MOUNTS") {
			return bad(name)
		}
		values[name] = value
	}
	address := values["OUTGATE_GATEWAY_ADDR"]
	host, port, err := net.SplitHostPort(address)
	if err != nil || !validHost(host) || !validPort(port) {
		return bad("OUTGATE_GATEWAY_ADDR")
	}
	origin := values["OUTGATE_SERVICE_GATEWAY_URL"]
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || !validHost(u.Hostname()) || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(origin, "#%\\") {
		return bad("OUTGATE_SERVICE_GATEWAY_URL")
	}
	// An explicit colon requires a valid nonzero decimal port; URL.Port alone
	// cannot distinguish an absent port from an empty one.
	authority := u.Host
	if strings.HasPrefix(authority, "[") {
		if net.ParseIP(u.Hostname()) == nil {
			return bad("OUTGATE_SERVICE_GATEWAY_URL")
		}
		end := strings.IndexByte(authority, ']')
		if end < 0 || (len(authority) > end+1 && (!strings.HasPrefix(authority[end+1:], ":") || !validPort(authority[end+2:]))) {
			return bad("OUTGATE_SERVICE_GATEWAY_URL")
		}
	} else if strings.Contains(authority, ":") {
		if strings.Count(authority, ":") != 1 || !validPort(u.Port()) {
			return bad("OUTGATE_SERVICE_GATEWAY_URL")
		}
	}
	if values["OUTGATE_TRANSPORT"] != "quic" {
		return bad("OUTGATE_TRANSPORT")
	}
	pathsRaw := values["OUTGATE_SERVICE_PATHS"]
	if strings.Count(pathsRaw, ",") >= 32 {
		return bad("OUTGATE_SERVICE_PATHS")
	}
	paths := strings.Split(pathsRaw, ",")
	for _, path := range paths {
		if _, err := v1.NormalizePrefix(path); err != nil {
			return bad("OUTGATE_SERVICE_PATHS")
		}
	}
	var mounts map[string]string
	if raw := values["OUTGATE_MOUNTS"]; raw != "" {
		if v1.ValidateControlJSON([]byte(raw)) != nil {
			return bad("OUTGATE_MOUNTS")
		}
		var entries map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &entries) != nil || len(entries) == 0 || len(entries) > 32 {
			return bad("OUTGATE_MOUNTS")
		}
		mounts = make(map[string]string, len(entries))
		for key, rawValue := range entries {
			var path string
			if string(rawValue) == "null" || json.Unmarshal(rawValue, &path) != nil || path == "" {
				return bad("OUTGATE_MOUNTS")
			}
			mounts[key] = path
		}
	}
	security := values["OUTGATE_SECURITY_CONFIG"]
	if strings.TrimSpace(security) != security {
		return bad("OUTGATE_SECURITY_CONFIG")
	}
	capabilities := v1.BaselineCapabilities()
	if mounts != nil {
		capabilities = append(capabilities, "mount_discovery")
	}
	r := v1.Register{Type: "register", ProtocolVersion: v1.Major, ProtocolMinor: 1,
		Capabilities: capabilities, RequiredCapabilities: append([]string(nil), capabilities...),
		ServiceID: values["OUTGATE_SERVICE_ID"], InstanceID: values["OUTGATE_INSTANCE_ID"], Version: values["OUTGATE_SERVICE_VERSION"],
		Paths: paths, Mounts: mounts, PathMode: "preserve", MaxConcurrentRequests: 128}
	d := Deployment{gatewayAddress: address, serviceGatewayURL: origin, securityConfig: security, register: r}
	// Validate the complete encoded message too: individually bounded fields can
	// still exceed the control frame limit (including JSON escaping expansion).
	if _, err := d.Register(); err != nil {
		return bad("registration")
	}
	return d, nil
}

func validPort(port string) bool {
	if port == "" {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
