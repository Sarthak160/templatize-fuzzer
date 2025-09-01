package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"path"
	"strings"
	"time"

	"http-api-fuzzer/internal"
)

func (s *Server) recordCall(endpoint string, request, response interface{}, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// If this is part of an existing chain, add to it
	if len(s.chains) > 0 {
		lastChain := &s.chains[len(s.chains)-1]
		lastChain.Sequence = append(lastChain.Sequence, APICall{
			Endpoint:   endpoint,
			Request:    request,
			Response:   response,
			StatusCode: status,
			Timestamp:  time.Now(),
		})
	}
}

func (s *Server) HealthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
}

func (s *Server) CreateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var data map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Generate ID if not provided
	id, ok := data["id"].(string)
	if !ok || id == "" {
		id = fmt.Sprintf("item_%d", rand.IntN(1000000))
		data["id"] = id
	}

	s.mu.Lock()
	s.data[id] = data
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	response := map[string]interface{}{
		"id":      id,
		"created": true,
		"data":    data,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/create", data, response, http.StatusCreated)
}

func (s *Server) ReadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := path.Base(r.URL.Path)
	s.mu.RLock()
	data, exists := s.data[id]
	s.mu.RUnlock()

	if !exists {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"id":   id,
		"data": data,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/read/"+id, nil, response, http.StatusOK)
}

func (s *Server) UpdateHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := path.Base(r.URL.Path)

	var updates map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	existing, exists := s.data[id]
	if exists {
		// Merge updates with existing data
		if existingMap, ok := existing.(map[string]interface{}); ok {
			for k, v := range updates {
				existingMap[k] = v
			}
			s.data[id] = existingMap
		}
	}
	s.mu.Unlock()

	if !exists {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"id":      id,
		"updated": true,
		"data":    existing,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/update/"+id, updates, response, http.StatusOK)
}

func (s *Server) DeleteHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := path.Base(r.URL.Path)

	s.mu.Lock()
	_, exists := s.data[id]
	if exists {
		delete(s.data, id)
	}
	s.mu.Unlock()

	if !exists {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"id":      id,
		"deleted": true,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/delete/"+id, nil, response, http.StatusOK)
}

func (s *Server) ListHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	items := make([]interface{}, 0, len(s.data))
	for id, data := range s.data {
		items = append(items, map[string]interface{}{
			"id":   id,
			"data": data,
		})
	}
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"count": len(items),
		"items": items,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/list", nil, response, http.StatusOK)
}

func (s *Server) AuthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var credentials map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&credentials); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Generate a mock JWT token
	token := fmt.Sprintf("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.%s.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		internal.RandomString(20))

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"token":     token,
		"expiresIn": 3600,
		"user": map[string]interface{}{
			"id":   fmt.Sprintf("user_%d", rand.IntN(1000)),
			"name": credentials["username"],
		},
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/auth", credentials, response, http.StatusOK)
}

func (s *Server) ProfileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check for Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Extract user ID from token (in a real system, you'd validate the JWT)
	token := strings.TrimPrefix(authHeader, "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) < 3 {
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}

	// Mock user profile based on token
	userId := fmt.Sprintf("user_%d", rand.IntN(1000))

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"id":   userId,
		"name": "Test User",
		"preferences": map[string]interface{}{
			"theme":         "dark",
			"language":      "en",
			"notifications": true,
		},
		"createdAt": time.Now().Format(time.RFC3339),
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/profile", nil, response, http.StatusOK)
}

func (s *Server) ChainHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var request struct {
		Depth    int                    `json:"depth"`
		Template map[string]interface{} `json:"template"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Generate nested JSON based on depth
	depth := request.Depth
	if depth > s.maxNesting {
		depth = s.maxNesting
	}

	generated := internal.GenerateNestedJSON(depth, request.Template)

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"depth":     depth,
		"generated": generated,
	}
	json.NewEncoder(w).Encode(response)

	s.recordCall("/chain", request, response, http.StatusOK)
}

func (s *Server) DebugChainsHandler(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.chains)
}

func (s *Server) DebugDataHandler(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.data)
}

// StartNewChain starts a new API call chain
func (s *Server) StartNewChain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chains = append(s.chains, APICallChain{Sequence: []APICall{}})
}
