//
// Copyright (C) 2022-2026 IOTech Ltd
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/common"
	commonDTO "github.com/edgexfoundry/go-mod-core-contracts/v4/dtos/common"

	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/container"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/interfaces/mocks"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/startup"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/config"
	"github.com/edgexfoundry/go-mod-bootstrap/v4/di"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequestTimeoutMiddleware(t *testing.T) {
	tests := []struct {
		name           string
		timeout        time.Duration
		handlerDelay   time.Duration
		expectedStatus int
		expectedBody   string
	}{
		{
			name:           "handler completes before timeout",
			timeout:        100 * time.Millisecond,
			handlerDelay:   0,
			expectedStatus: http.StatusOK,
			expectedBody:   "ok",
		},
		{
			name:           "handler exceeds timeout",
			timeout:        10 * time.Millisecond,
			handlerDelay:   500 * time.Millisecond,
			expectedStatus: http.StatusServiceUnavailable,
			expectedBody:   "request timeout",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			e := echo.New()
			e.Use(RequestTimeoutMiddleware(testCase.timeout))
			e.GET("/", func(c echo.Context) error {
				if testCase.handlerDelay > 0 {
					time.Sleep(testCase.handlerDelay)
				}
				return c.String(http.StatusOK, "ok")
			})

			req, err := http.NewRequest(http.MethodGet, "/", nil)
			require.NoError(t, err)

			recorder := httptest.NewRecorder()
			e.ServeHTTP(recorder, req)

			assert.Equal(t, testCase.expectedStatus, recorder.Code)
			assert.Equal(t, testCase.expectedBody, recorder.Body.String())
		})
	}
}

func newHttpServerTestDic(port int) *di.Container {
	cfg := &mocks.Configuration{}
	cfg.On("GetBootstrap").Return(config.BootstrapConfiguration{
		Service: &config.ServiceInfo{Host: "127.0.0.1", Port: port, RequestTimeout: "5s"},
	})
	return di.NewContainer(di.ServiceConstructorMap{
		container.LoggingClientInterfaceName: func(get di.Get) interface{} { return logger.NewMockClient() },
		container.ConfigurationInterfaceName: func(get di.Get) interface{} { return cfg },
	})
}

func TestBootstrapHandlerServesEarlyListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port

	router := echo.New()
	router.GET("/ping", func(c echo.Context) error { return c.String(http.StatusOK, "pong") })
	server := NewHttpServer(router, true, "test")
	dic := newHttpServerTestDic(port)
	dic.Update(di.ServiceConstructorMap{container.WebListenerName: func(get di.Get) interface{} { return ln }})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	require.True(t, server.BootstrapHandler(ctx, &wg, startup.NewTimer(1, 1), dic))
	// taken from the DIC so bootstrap does not close it
	assert.Nil(t, container.WebListenerFrom(dic.Get))

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", port))
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	cancel()
	wg.Wait()
	assert.False(t, server.IsRunning())
}

// The failure path ends in os.Exit(1), so each case runs in a child process. A goroutine waiting on
// !IsRunning() (like a DB close handler) used to deadlock wg.Wait() there, hanging the child.
func TestBootstrapHandlerExitsWhenServerFails(t *testing.T) {
	if mode := os.Getenv("HTTPSERVER_FAIL_MODE"); mode != "" {
		runFailingServer(mode)
		return
	}

	for _, mode := range []string{"port-in-use", "early-listener"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBootstrapHandlerExitsWhenServerFails$") // #nosec G204 G702 -- re-runs this test binary
			cmd.Env = append(os.Environ(), "HTTPSERVER_FAIL_MODE="+mode)
			err := cmd.Run()

			require.NoError(t, ctx.Err(), "process hung instead of exiting")
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, 1, exitErr.ExitCode())
		})
	}
}

// runFailingServer exits 2 on setup failure, so only the web server failure path can produce exit code 1.
func runFailingServer(mode string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	server := NewHttpServer(echo.New(), true, "test")
	dic := newHttpServerTestDic(ln.Addr().(*net.TCPAddr).Port) // port in use: ListenOnMode fails
	if mode == "early-listener" {
		_ = ln.Close() // Serve on the early listener fails
		dic.Update(di.ServiceConstructorMap{container.WebListenerName: func(get di.Get) interface{} { return ln }})
	}

	ctx, cancel := context.WithCancel(context.Background())
	dic.Update(di.ServiceConstructorMap{container.CancelFuncName: func(get di.Get) interface{} { return cancel }})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		for server.IsRunning() {
			time.Sleep(10 * time.Millisecond)
		}
	}()

	if !server.BootstrapHandler(ctx, &wg, startup.NewTimer(1, 1), dic) {
		os.Exit(2)
	}
	time.Sleep(time.Minute) // the failure path exits the process before this
}

func TestRequestLimitMiddleware(t *testing.T) {
	e := echo.New()
	lc := logger.NewMockClient()
	payload := make([]byte, 2048)
	tests := []struct {
		name          string
		sizeLimit     int64
		errorExpected bool
	}{
		{"Valid unlimited size", int64(0), false},
		{"Valid size", int64(2), false},
		{"Invalid size", int64(1), true},
	}

	for _, testCase := range tests {
		middleware := RequestLimitMiddleware(testCase.sizeLimit, lc)
		handler := middleware(simpleHandler)

		reader := strings.NewReader(string(payload))
		req, err := http.NewRequest(http.MethodPost, "/", reader)
		require.NoError(t, err)

		recorder := httptest.NewRecorder()
		c := e.NewContext(req, recorder)
		err = handler(c)
		assert.NoError(t, err)

		resp := recorder.Result()

		if testCase.errorExpected {
			var res commonDTO.BaseResponse
			err = json.Unmarshal(recorder.Body.Bytes(), &res)
			require.NoError(t, err)

			assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode, "http status code is not as expected")
			assert.Equal(t, common.ContentTypeJSON, resp.Header.Get(common.ContentType), "http header Content-Type is not as expected")
			assert.Equal(t, http.StatusRequestEntityTooLarge, int(res.StatusCode), "Response status code not as expected")
			assert.NotEmpty(t, res.Message, "Response message doesn't contain the error message")
		}
	}
}
