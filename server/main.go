package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

type Server struct {
	mu         sync.RWMutex
	data       map[string]interface{}
	chains     []APICallChain
	port       int
	maxNesting int
}

type APICallChain struct {
	Sequence []APICall `json:"sequence"`
}

type APICall struct {
	Endpoint   string      `json:"endpoint"`
	Request    interface{} `json:"request,omitempty"`
	Response   interface{} `json:"response,omitempty"`
	StatusCode int         `json:"status_code"`
	Timestamp  time.Time   `json:"timestamp"`
}

func main() {
	port := 8080
	if p := os.Getenv("PORT"); p != "" {
		if pInt, err := strconv.Atoi(p); err == nil {
			port = pInt
		}
	}

	maxNesting := 3
	if mn := os.Getenv("MAX_NESTING"); mn != "" {
		if mnInt, err := strconv.Atoi(mn); err == nil {
			maxNesting = mnInt
		}
	}

	server := &Server{
		data:       make(map[string]interface{}),
		port:       port,
		maxNesting: maxNesting,
	}

	mux := http.NewServeMux()

	// CRUD endpoints
	mux.HandleFunc("/create", server.CreateHandler)
	mux.HandleFunc("/read/", server.ReadHandler)
	mux.HandleFunc("/update/", server.UpdateHandler)
	mux.HandleFunc("/delete/", server.DeleteHandler)
	mux.HandleFunc("/list", server.ListHandler)

	// Special endpoints for chaining
	mux.HandleFunc("/auth", server.AuthHandler)
	mux.HandleFunc("/profile", server.ProfileHandler)
	mux.HandleFunc("/chain", server.ChainHandler)

	// Debug endpoints
	mux.HandleFunc("/debug/chains", server.DebugChainsHandler)
	mux.HandleFunc("/debug/data", server.DebugDataHandler)
	mux.HandleFunc("/health", server.HealthHandler)

	log.Printf("Starting server on port %d with max nesting %d", port, maxNesting)
	log.Fatal(http.ListenAndServe(fmt.Sprintf(":%d", port), mux))
}
