//
// Copyright (C) 2026 IOTech Ltd
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/handlers"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/interfaces"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/startup"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/di"
)

func TestUsesHttpServer(t *testing.T) {
	selfBinding := func(context.Context, *sync.WaitGroup, startup.Timer, *di.Container) bool { return true }
	httpServer := handlers.NewHttpServer(nil, true, "test").BootstrapHandler

	assert.True(t, usesHttpServer([]interfaces.BootstrapHandler{selfBinding, httpServer}))
	assert.False(t, usesHttpServer([]interfaces.BootstrapHandler{selfBinding}))
}
