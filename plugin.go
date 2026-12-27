// Package secretservice serves the secret driver `secret_service`: the values of secrets are items of the
// Secret Service, the D-Bus interface of the keyrings of desktop sessions.
//
// Core calls NewServer in its own process for the copy its binary carries, and cmd/serve starts the
// same server as a process of its own (D-CORE-4, D-PROTO-3).
package secretservice

import (
	"fmt"
	"os"

	"github.com/opencharly/sdk"
	pb "github.com/opencharly/spec/proto"
)

// NewServer is the plugin's method-table server. A plugin has no environment (D-PROTO-2), so the session bus
// is the one systemd opens for the user at its fixed place, for the built-in copy too.
func NewServer() pb.CharlyServer {
	k := keyring{bus: fmt.Sprintf("unix:path=/run/user/%d/bus", os.Getuid())}
	return sdk.NewDriverServer("github.com/opencharly/plugin-secret-service", "secret_service",
		sdk.DriverMethods{Read: k.read, Write: k.write, Enumerate: k.enumerate, Erase: k.erase})
}
