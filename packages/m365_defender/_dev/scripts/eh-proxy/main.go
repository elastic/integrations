// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

// Command main is a minimal HTTP forward proxy for script tests. It logs
// every request it handles so a test can check that traffic used the proxy:
//
//	CONNECT host:port       a tunnelled connection, such as the WebSocket
//	                        connection to Event Hubs
//	HTTP METHOD url         a plain HTTP request, such as Blob Storage
//
// A request for /health is answered directly, for the container health check.
package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"time"
)

func main() {
	fwd := &httputil.ReverseProxy{
		// The request URL is already absolute when a client uses a proxy.
		Director: func(*http.Request) {},
		Transport: &http.Transport{
			// Do not chain to another proxy.
			Proxy: nil,
		},
	}

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			log.Printf("CONNECT %s", r.Host)
			tunnel(w, r)
		case r.URL.IsAbs():
			log.Printf("HTTP %s %s", r.Method, r.URL)
			fwd.ServeHTTP(w, r)
		case r.URL.Path == "/health":
			io.WriteString(w, "ok\n")
		default:
			log.Printf("rejected %s %s: not a proxy request", r.Method, r.URL)
			http.Error(w, "not a proxy request", http.StatusBadRequest)
		}
	})

	log.Printf("proxy listening on :8888")
	log.Fatal(http.ListenAndServe(":8888", h))
}

// tunnel connects to the host in the CONNECT request and copies data in both
// directions until either side closes.
func tunnel(w http.ResponseWriter, r *http.Request) {
	dst, err := net.DialTimeout("tcp", r.Host, 10*time.Second)
	if err != nil {
		log.Printf("dial %s: %v", r.Host, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer dst.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	src, _, err := hj.Hijack()
	if err != nil {
		log.Printf("hijack: %v", err)
		return
	}
	defer src.Close()

	_, err = io.WriteString(src, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(dst, src); done <- struct{}{} }()
	go func() { io.Copy(src, dst); done <- struct{}{} }()
	<-done
}
