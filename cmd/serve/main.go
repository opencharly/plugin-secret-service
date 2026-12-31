// Command serve runs the plugin as a process of its own, on the descriptors core hands it.
package main

import (
	secretservice "github.com/opencharly/plugin-secret-service"
	"github.com/opencharly/spec/transport"
)

func main() { transport.Serve(secretservice.NewServer()) }
