//
// Copyright (C) 2026 IOTech Ltd
//
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"net"

	"github.com/edgexfoundry/go-mod-bootstrap/v4/di"
)

// WebListenerName contains the name of the web server listener bound early by bootstrap in the DIC.
var WebListenerName = di.TypeInstanceToName((*net.Listener)(nil))

// WebListenerFrom helper function queries the DIC and returns the early bound web server listener, or nil.
func WebListenerFrom(get di.Get) net.Listener {
	ln, _ := get(WebListenerName).(net.Listener)
	return ln
}
