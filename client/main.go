package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"http-api-fuzzer/internal"

	yaml "sigs.k8s.io/yaml/goyaml.v2"
)

// Configurations
type FuzzerConfig struct {
	ServerURL   string
	Seed        int64
	TotalCalls  int
	MaxNesting  int
	UseChaining bool
	SessionTime time.Duration
	OutputFile  string
}

type CanonicalChain struct {
	VariableName string              `yaml:"variable_name"`
	Value        string              `yaml:"value"`
	Producer     CanonicalProducer   `yaml:"producer"`
	Consumers    []CanonicalConsumer `yaml:"consumers"`
}

type CanonicalProducer struct {
	RequestID string `yaml:"request_id"`
	Part      string `yaml:"part"` // e.g., "ResponseBody"
	Path      string `yaml:"path"` // e.g., "token"
}

type CanonicalConsumer struct {
	RequestID string `yaml:"request_id"`
	Part      string `yaml:"part"` // e.g., "RequestHeader", "RequestURL", "RequestBody"
	Path      string `yaml:"path"` // e.g., "Authorization", "URL_PATH", "owner"
}

type ProducedValue struct {
	CallID    string      `json:"call_id"`
	FieldPath string      `json:"field_path"`
	Value     interface{} `json:"value"`
	Variable  string      `json:"variable"`
	Timestamp time.Time   `json:"timestamp"`
}

type ConsumedValue struct {
	CallID    string `json:"call_id"`
	FieldPath string `json:"field_path"`
	SourceID  string `json:"source_id"`
	Type      string `json:"type"`
	Variable  string `json:"variable"`
}

type APICall struct {
	Endpoint       string                   `json:"endpoint"`
	Request        interface{}              `json:"request,omitempty"`
	RequestHeaders http.Header              `json:"request_headers,omitempty"`
	Response       interface{}              `json:"response,omitempty"`
	StatusCode     int                      `json:"status_code"`
	Timestamp      time.Time                `json:"timestamp"`
	RequestID      string                   `json:"request_id"`
	ProducedValues []ProducedValue          `json:"produced_values,omitempty"`
	ConsumedValues map[string]ConsumedValue `json:"consumed_values,omitempty"`
}

type APIChain struct {
	Sequence []APICall `json:"sequence"`
}

// NEW: Structures for Generative Chaining
// =======================================

// A ChainTemplate defines a specific sequence of API calls and their dependencies.
type ChainTemplate struct {
	Name        string
	Description string
	Steps       []ChainStep
}

// ChainStep represents a single API call within a template.
type ChainStep struct {
	Endpoint string
	Method   string
	Produce  map[string]string // Key: variable name (e.g., "authToken"), Value: JSON path (e.g., "token")
	Consume  []ConsumptionRule
}

// ConsumptionRule describes how to use a stored variable in a request.
type ConsumptionRule struct {
	Variable string // The name of the variable to use (e.g., "authToken")
	Type     string // "url", "header", or "body"
	Target   string // Placeholder for url, header name, or body JSON key
}

// Pre-defined templates for the generative fuzzer.
var chainTemplates = []ChainTemplate{
	{
		Name:        "Auth and Profile Check",
		Description: "Logs in a user and then uses the token to fetch their profile.",
		Steps: []ChainStep{
			{
				Endpoint: "/auth",
				Method:   "POST",
				Produce:  map[string]string{"authToken": "token"},
			},
			{
				Endpoint: "/profile",
				Method:   "GET",
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}},
			},
		},
	},
	{
		Name:        "Full Item Lifecycle",
		Description: "Creates an item, reads it, updates it, and finally deletes it.",
		Steps: []ChainStep{
			{Endpoint: "/auth", Method: "POST", Produce: map[string]string{"authToken": "token"}},
			{
				Endpoint: "/create",
				Method:   "POST",
				Produce:  map[string]string{"itemId": "id"},
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}},
			},
			{
				Endpoint: "/read/{itemId}",
				Method:   "GET",
				Consume: []ConsumptionRule{
					{Variable: "authToken", Type: "header", Target: "Authorization"},
					{Variable: "itemId", Type: "url", Target: "{itemId}"},
				},
			},
			{
				Endpoint: "/update/{itemId}",
				Method:   "PUT",
				Consume: []ConsumptionRule{
					{Variable: "authToken", Type: "header", Target: "Authorization"},
					{Variable: "itemId", Type: "url", Target: "{itemId}"},
				},
			},
			{
				Endpoint: "/delete/{itemId}",
				Method:   "DELETE",
				Consume: []ConsumptionRule{
					{Variable: "authToken", Type: "header", Target: "Authorization"},
					{Variable: "itemId", Type: "url", Target: "{itemId}"},
				},
			},
		},
	},
}

type Fuzzer struct {
	config          FuzzerConfig
	httpClient      *http.Client
	chains          []APIChain
	token           string
	itemIDs         []string
	producedValues  []ProducedValue
	requestCount    int
	fieldCounters   map[string]int
	valueToVariable map[string]string
	fieldValueMap   map[string]map[string]string
	// concurrency controls
	mu            sync.Mutex
	atomicCounter int64
}

func main() {
	// go func() {
	fmt.Println("Starting pprof server for debugging...")
	// 	err := http.ListenAndServe("localhost:6060", nil)
	// 	if err != nil {
	// 		fmt.Println("Failed to start the pprof server for debugging", err)
	// 		return
	// 	}
	// }()
	// Parse command line flags
	serverURL := flag.String("url", "http://localhost:8080", "Server URL")
	seed := flag.Int64("seed", time.Now().UnixNano(), "Random seed")
	totalCalls := flag.Int("calls", 50, "Total number of API calls (for discovery) or templates (for generative)")
	maxNesting := flag.Int("nesting", 3, "Maximum nesting level for JSON generation")
	useChaining := flag.Bool("chaining", true, "Enable API chaining (discovery mode)")
	sessionTime := flag.Duration("time", 300*time.Second, "Session duration")
	outputFile := flag.String("output", "api_chains.json", "Output file for API chains")
	generativeMode := flag.Bool("generative", false, "Run in generative, template-based mode") // NEW FLAG
	concurrency := flag.Int("concurrency", 2, "Number of concurrent chains to run (per-chain concurrency)")
	outputYamlFile := flag.String("output-yaml", "fuzzer_chains.yaml", "Output file for chain analysis in YAML format")
	flag.Parse()

	config := FuzzerConfig{
		ServerURL:   *serverURL,
		Seed:        *seed,
		TotalCalls:  *totalCalls,
		MaxNesting:  *maxNesting,
		UseChaining: *useChaining,
		SessionTime: *sessionTime,
		OutputFile:  *outputFile,
	}

	// Initialize and run fuzzer
	fuzzer := NewFuzzer(config)
	// set concurrency into config via fieldValueMap as lightweight carry (avoid changing struct)
	if *concurrency < 1 {
		*concurrency = 1
	}
	// store concurrency as string in fieldValueMap["__concurrency"] for later use
	fuzzer.mu.Lock()
	if fuzzer.fieldValueMap == nil {
		fuzzer.fieldValueMap = make(map[string]map[string]string)
	}
	fuzzer.fieldValueMap["__concurrency"] = map[string]string{"v": strconv.Itoa(*concurrency)}
	fuzzer.mu.Unlock()

	if *generativeMode {
		fuzzer.RunGenerative()
	} else {
		fuzzer.Run()
	}

	// Always run the analysis at the end
	fuzzer.PrintChainAnalysis()
	fuzzer.SaveChains()

	// NEW: Save the analysis for verification
	if *outputYamlFile != "" {
		fuzzer.SaveChainsAsYAML(*outputYamlFile)
	}
}

func NewFuzzer(config FuzzerConfig) *Fuzzer {
	// Tune transport for high-throughput workloads: larger connection pool,
	// keep-alive enabled, and reasonable timeouts. This significantly
	// improves requests/sec when executing many calls.
	transport := &http.Transport{
		MaxIdleConns:          1000,
		MaxIdleConnsPerHost:   1000,
		MaxConnsPerHost:       1000,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
	}

	return &Fuzzer{
		config:          config,
		httpClient:      client,
		chains:          make([]APIChain, 0),
		itemIDs:         make([]string, 0),
		producedValues:  make([]ProducedValue, 0),
		requestCount:    0,
		fieldCounters:   make(map[string]int),
		valueToVariable: make(map[string]string),
		fieldValueMap:   make(map[string]map[string]string),
	}
}

// Run is the original discovery-based fuzzer
func (f *Fuzzer) Run() {
	log.Printf("Starting DISCOVERY fuzzer with config: %+v", f.config)
	// ... (rest of Run is unchanged)
	f.startNewChain()
	timer := time.NewTimer(f.config.SessionTime)
	defer timer.Stop()
	callCount := 0
	for callCount < f.config.TotalCalls {
		select {
		case <-timer.C:
			log.Printf("Session time expired after %v", f.config.SessionTime)
			return
		default:
			f.makeAPICall(callCount)
			callCount++
		}
	}
	log.Printf("Completed %d API calls", callCount)
}

// NEW: RunGenerative executes pre-defined API chain templates.
func (f *Fuzzer) RunGenerative() {
	log.Printf("Starting GENERATIVE fuzzer, will execute %d templates...", f.config.TotalCalls)
	fmt.Println()

	// Read concurrency
	concurrency := 1
	f.mu.Lock()
	if m, ok := f.fieldValueMap["__concurrency"]; ok {
		if v, ok2 := m["v"]; ok2 {
			if i, err := strconv.Atoi(v); err == nil && i > 0 {
				concurrency = i
			}
		}
	}
	f.mu.Unlock()

	// Worker pool: start `concurrency` goroutines, each will execute chains sequentially.
	jobs := make(chan ChainTemplate)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tmpl := range jobs {
				// Each worker runs the template steps sequentially and merges results safely.
				f.executeTemplateConcurrent(tmpl)
			}
		}()
	}

	// Enqueue jobs
	for i := 0; i < f.config.TotalCalls; i++ {
		template := chainTemplates[i%len(chainTemplates)]
		f.logTemplateIntent(template)
		jobs <- template
	}
	close(jobs)
	wg.Wait()

	log.Printf("Completed execution of %d templates.", f.config.TotalCalls)
}

// executeTemplateConcurrent runs a template sequentially in local variables
// and merges the recorded calls into global fuzzer state under lock to
// preserve linkage safety for that chain.
func (f *Fuzzer) executeTemplateConcurrent(template ChainTemplate) {
	// local chain container
	localChain := APIChain{Sequence: []APICall{}}
	variables := make(map[string]interface{})

	for i, step := range template.Steps {
		reqBody := make(map[string]interface{})
		endpoint := step.Endpoint
		authToken := ""

		for _, rule := range step.Consume {
			value, ok := variables[rule.Variable]
			if !ok {
				log.Printf("Chain broken: variable '%s' not found for step %d in '%s'", rule.Variable, i+1, template.Name)
				return
			}
			valueStr := toString(value)

			switch rule.Type {
			case "url":
				endpoint = strings.Replace(endpoint, rule.Target, valueStr, 1)
			case "header":
				if rule.Target == "Authorization" {
					authToken = valueStr
				}
			case "body":
				reqBody[rule.Target] = value
			}
		}

		if (step.Method == "POST" || step.Method == "PUT") && step.Endpoint != "/auth" {
			for k, v := range internal.GenerateRandomJSON() {
				if _, exists := reqBody[k]; !exists {
					reqBody[k] = v
				}
			}
		} else if step.Endpoint == "/auth" {
			reqBody["username"] = "user_" + internal.RandomString(5)
			reqBody["password"] = "pass_" + internal.RandomString(10)
		}

		var bodyForRequest interface{} = reqBody
		if step.Method == "GET" || step.Method == "DELETE" || len(reqBody) == 0 {
			bodyForRequest = nil
		}

		respBody, statusCode, reqHeaders := f.doRequest(step.Method, endpoint, bodyForRequest, authToken)

		// Use the request ID generated by doRequest (if present) so IDs match the HTTP requests.
		rid := ""
		if reqHeaders != nil {
			rid = reqHeaders.Get("X-Request-ID")
		}
		if rid == "" {
			rid = fmt.Sprintf("test-%d", atomic.AddInt64(&f.atomicCounter, 1))
		}

		// Build local APICall with the actual request ID and produced values annotated with it.
		localCall := APICall{
			Endpoint:       endpoint,
			Request:        bodyForRequest,
			RequestHeaders: reqHeaders,
			Response:       respBody,
			StatusCode:     statusCode,
			Timestamp:      time.Now(),
			RequestID:      rid,
			ProducedValues: f.extractProducedValues(respBody, rid),
			ConsumedValues: nil,
		}
		localChain.Sequence = append(localChain.Sequence, localCall)

		if statusCode < 200 || statusCode >= 300 {
			log.Printf("Chain step failed with status %d for endpoint %s. Stopping chain.", statusCode, endpoint)
			break
		}

		if respMap, ok := respBody.(map[string]interface{}); ok {
			for varName, jsonPath := range step.Produce {
				val, found := getValueByPath(respMap, jsonPath)
				if found {
					variables[varName] = val
				} else {
					log.Printf("WARN: Could not find path '%s' in response for step %d", jsonPath, i+1)
				}
			}
		}
	}

	// Merge localChain into global state under lock
	f.mu.Lock()
	// Append produced values to global producedValues and add the chain
	for idx := range localChain.Sequence {
		f.producedValues = append(f.producedValues, localChain.Sequence[idx].ProducedValues...)
	}
	f.chains = append(f.chains, localChain)
	f.mu.Unlock()
}

// NEW: Logs the intended chain before execution.
func (f *Fuzzer) logTemplateIntent(template ChainTemplate) {
	fmt.Println("📜 Intended API Chain Plan")
	fmt.Println("===========================")
	fmt.Printf("🔗 Template: %s (%s)\n", template.Name, template.Description)
	for i, step := range template.Steps {
		branch := "├─"
		if i == len(template.Steps)-1 {
			branch = "└─"
		}
		fmt.Printf("  %s STEP %d: %s %s\n", branch, i+1, step.Method, step.Endpoint)

		for varName, jsonPath := range step.Produce {
			fmt.Printf("    └── PRODUCE: Save response field '%s' as variable '{{%s}}'\n", jsonPath, varName)
		}
		for _, rule := range step.Consume {
			fmt.Printf("    └── CONSUME: Use variable '{{%s}}' in request %s at '%s'\n", rule.Variable, strings.ToUpper(rule.Type), rule.Target)
		}
	}
	fmt.Println("---------------------------")
}

// NEW: Executes a single chain template.
func (f *Fuzzer) executeTemplate(template ChainTemplate) {
	variables := make(map[string]interface{})
	f.startNewChain()

	for i, step := range template.Steps {
		reqBody := make(map[string]interface{})
		endpoint := step.Endpoint
		authToken := ""

		for _, rule := range step.Consume {
			value, ok := variables[rule.Variable]
			if !ok {
				log.Printf("Chain broken: variable '%s' not found for step %d in '%s'", rule.Variable, i+1, template.Name)
				return
			}
			valueStr := toString(value)

			switch rule.Type {
			case "url":
				endpoint = strings.Replace(endpoint, rule.Target, valueStr, 1)
			case "header":
				if rule.Target == "Authorization" {
					authToken = valueStr
				}
			case "body":
				reqBody[rule.Target] = value
			}
		}

		// Add random data for POST/PUT bodies, filling in around consumed values.
		if (step.Method == "POST" || step.Method == "PUT") && step.Endpoint != "/auth" {
			for k, v := range internal.GenerateRandomJSON() {
				if _, exists := reqBody[k]; !exists {
					reqBody[k] = v
				}
			}
		} else if step.Endpoint == "/auth" {
			reqBody["username"] = "user_" + internal.RandomString(5)
			reqBody["password"] = "pass_" + internal.RandomString(10)
		}

		var respBody interface{}
		var statusCode int
		var reqHeaders http.Header
		var bodyForRequest interface{} = reqBody
		if step.Method == "GET" || step.Method == "DELETE" || len(reqBody) == 0 {
			bodyForRequest = nil
		}
		respBody, statusCode, reqHeaders = f.doRequest(step.Method, endpoint, bodyForRequest, authToken)
		f.recordCall(endpoint, bodyForRequest, reqHeaders, respBody, statusCode, nil)

		if statusCode < 200 || statusCode >= 300 {
			log.Printf("Chain step failed with status %d for endpoint %s. Stopping chain.", statusCode, endpoint)
			return
		}

		if respMap, ok := respBody.(map[string]interface{}); ok {
			for varName, jsonPath := range step.Produce {
				val, found := getValueByPath(respMap, jsonPath)
				if found {
					variables[varName] = val
				} else {
					log.Printf("WARN: Could not find path '%s' in response for step %d", jsonPath, i+1)
				}
			}
		}
	}
	log.Printf("Successfully completed chain template: %s", template.Name)
}

// NEW: Helper to extract a value from a nested map using a simple dot-separated path.
func getValueByPath(data map[string]interface{}, path string) (interface{}, bool) {
	parts := strings.Split(path, ".")
	var current interface{} = data
	for _, part := range parts {
		if m, ok := current.(map[string]interface{}); ok {
			if val, exists := m[part]; exists {
				current = val
			} else {
				return nil, false
			}
		} else {
			return nil, false
		}
	}
	return current, true
}

// ... (The rest of the file remains the same as the previous solution)

// makeAPICall is part of the original discovery-based fuzzer
func (f *Fuzzer) makeAPICall(callIndex int) {
	// ... unchanged
	endpoint := f.chooseEndpoint(callIndex)
	var reqBody map[string]interface{}
	var respBody interface{}
	var statusCode int
	var consumedValues map[string]ConsumedValue
	var reqHeaders http.Header // MODIFIED: variable to hold request headers

	method := getMethodFromEndpoint(endpoint)
	reqBody = make(map[string]interface{})

	if method == "POST" || method == "PUT" || endpoint == "/chain" || endpoint == "/profile" {
		consumedValues = f.extractAndUseDependencies(endpoint, reqBody)
	} else {
		consumedValues = make(map[string]ConsumedValue)
	}

	actualEndpoint := endpoint // Default actual endpoint to the template
	// Handle different endpoints
	switch endpoint {
	case "/auth":
		reqBody["username"] = "user_" + internal.RandomString(5)
		reqBody["password"] = "pass_" + internal.RandomString(10)
		respBody, statusCode, reqHeaders = f.doRequest("POST", actualEndpoint, reqBody, "")

	case "/profile":
		respBody, statusCode, reqHeaders = f.doRequest("GET", actualEndpoint, nil, f.token)

	case "/create":
		for k, v := range internal.GenerateRandomJSON() {
			reqBody[k] = v
		}
		respBody, statusCode, reqHeaders = f.doRequest("POST", actualEndpoint, reqBody, f.token)
		if respMap, ok := respBody.(map[string]interface{}); ok && statusCode == 201 {
			if id, exists := respMap["id"]; exists {
				if idStr, ok := id.(string); ok {
					f.itemIDs = append(f.itemIDs, idStr)
				}
			}
		}

	case "/chain":
		for k, v := range internal.GenerateRandomJSON() {
			reqBody[k] = v
		}
		respBody, statusCode, reqHeaders = f.doRequest("POST", actualEndpoint, reqBody, f.token)

	case "/list":
		respBody, statusCode, reqHeaders = f.doRequest("GET", actualEndpoint, nil, f.token)

	default:
		if strings.Contains(endpoint, "/read/") || strings.Contains(endpoint, "/update/") || strings.Contains(endpoint, "/delete/") {
			if len(f.itemIDs) == 0 {
				log.Printf("No items available for %s, skipping call", endpoint)
				return
			}
			itemID := f.itemIDs[len(f.itemIDs)-1]
			actualEndpoint = strings.Replace(endpoint, "{id}", itemID, 1)

			if strings.Contains(endpoint, "/update/") {
				consumedValues = f.extractAndUseDependencies(actualEndpoint, reqBody)
				for k, v := range internal.GenerateRandomJSON() {
					reqBody[k] = v
				}
				respBody, statusCode, reqHeaders = f.doRequest("PUT", actualEndpoint, reqBody, f.token)
			} else if strings.Contains(endpoint, "/delete/") {
				consumedValues = f.extractAndUseDependencies(actualEndpoint, reqBody)
				respBody, statusCode, reqHeaders = f.doRequest("DELETE", actualEndpoint, nil, f.token)
				if statusCode == 200 {
					f.itemIDs = f.itemIDs[:len(f.itemIDs)-1]
				}
			} else {
				consumedValues = f.extractAndUseDependencies(actualEndpoint, reqBody)
				respBody, statusCode, reqHeaders = f.doRequest("GET", actualEndpoint, nil, f.token)
			}
		} else {
			consumedValues = f.extractAndUseDependencies(actualEndpoint, reqBody)
			respBody, statusCode, reqHeaders = f.doRequest(getMethodFromEndpoint(actualEndpoint), actualEndpoint, reqBody, f.token)
		}
	}

	f.recordCall(actualEndpoint, reqBody, reqHeaders, respBody, statusCode, consumedValues) // MODIFIED: pass headers
}

func (f *Fuzzer) doRequest(method, endpoint string, body interface{}, authToken string) (interface{}, int, http.Header) {
	// ... unchanged
	// Use atomic counter for unique request IDs in concurrent runs
	requestID := fmt.Sprintf("test-%d", atomic.AddInt64(&f.atomicCounter, 1))
	url := f.config.ServerURL + endpoint

	var req *http.Request
	var err error

	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			log.Printf("Error marshaling request body: %v", err)
			return nil, 0, nil
		}
		req, err = http.NewRequest(method, url, bytes.NewReader(jsonBody))
		if err != nil {
			log.Printf("Error creating request: %v", err)
			return nil, 0, nil
		}
		req.Header.Set("Content-Type", "application/json")
	} else {
		req, err = http.NewRequest(method, url, nil)
		if err != nil {
			log.Printf("Error creating request: %v", err)
			return nil, 0, nil
		}
	}

	req.Header.Set("X-Request-ID", requestID)
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	requestHeaders := req.Header.Clone()

	resp, err := f.httpClient.Do(req)
	if err != nil {
		log.Printf("Error making request to %s: %v", endpoint, err)
		return nil, 0, requestHeaders
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("Error reading response body from %s: %v", endpoint, err)
		return nil, resp.StatusCode, requestHeaders
	}

	bodyStr := string(bodyBytes)
	if bodyStr == "" || bodyStr == "null" {
		return map[string]interface{}{}, resp.StatusCode, requestHeaders
	}

	var respBody interface{}
	if err := json.Unmarshal(bodyBytes, &respBody); err != nil {
		log.Printf("Error decoding JSON response from %s: %v", endpoint, err)
		log.Printf("Response body: %s", bodyStr)
		return nil, resp.StatusCode, requestHeaders
	}

	return respBody, resp.StatusCode, requestHeaders
}
func (f *Fuzzer) chooseEndpoint(callIndex int) string {
	// ... unchanged
	endpoints := []string{
		"/auth", "/profile", "/create", "/list", "/chain",
		"/read/{id}", "/update/{id}", "/delete/{id}",
	}

	if f.config.UseChaining {
		if callIndex < 5 {
			return endpoints[callIndex%4] // auth, profile, create, list
		}
		return endpoints[callIndex%len(endpoints)]
	}

	return endpoints[callIndex%len(endpoints)]
}
func (f *Fuzzer) extractAndUseDependencies(endpoint string, reqBody map[string]interface{}) map[string]ConsumedValue {
	// ... unchanged
	consumed := make(map[string]ConsumedValue)
	currentRequestID := fmt.Sprintf("test-%d", f.requestCount+1)

	processedFieldPaths := make(map[string]bool)

	for _, produced := range f.producedValues {
		if processedFieldPaths[produced.FieldPath] {
			continue
		}
		processedFieldPaths[produced.FieldPath] = true

		if consumedValue := f.useProducedValue(produced, endpoint, reqBody, currentRequestID); consumedValue != nil {
			if consumedValue.Type != "body" || f.isFieldActuallyUsed(consumedValue.FieldPath, reqBody, produced.Value) {
				consumed[produced.FieldPath] = *consumedValue
			}
		}
	}
	return consumed
}
func (f *Fuzzer) isFieldActuallyUsed(fieldPath string, reqBody map[string]interface{}, expectedValue interface{}) bool {
	// ... unchanged
	if value, exists := reqBody[fieldPath]; exists {
		return value == expectedValue
	}
	return false
}
func (f *Fuzzer) useProducedValue(produced ProducedValue, endpoint string, reqBody map[string]interface{}, currentRequestID string) *ConsumedValue {
	// ... unchanged
	switch {
	case endpoint == "/profile" && produced.FieldPath == "token":
		f.token = toString(produced.Value)
		return &ConsumedValue{
			CallID:    currentRequestID,
			FieldPath: "Authorization",
			SourceID:  produced.CallID,
			Type:      "header",
			Variable:  produced.Variable,
		}

	case (endpoint == "/create" || endpoint == "/update" || endpoint == "/chain") &&
		produced.FieldPath == "user.id":
		if _, exists := reqBody["owner"]; !exists {
			reqBody["owner"] = produced.Value
			return &ConsumedValue{
				CallID:    currentRequestID,
				FieldPath: "owner",
				SourceID:  produced.CallID,
				Type:      "body",
				Variable:  produced.Variable,
			}
		}

	case (endpoint == "/create" || endpoint == "/update" || endpoint == "/chain") &&
		strings.HasSuffix(produced.FieldPath, ".id") && !strings.Contains(produced.FieldPath, "user"):
		fieldName := "item_id"
		if _, exists := reqBody[fieldName]; !exists {
			reqBody[fieldName] = produced.Value
			return &ConsumedValue{
				CallID:    currentRequestID,
				FieldPath: fieldName,
				SourceID:  produced.CallID,
				Type:      "body",
				Variable:  produced.Variable,
			}
		}
	}
	return nil
}
func (f *Fuzzer) extractProducedValues(respBody interface{}, callID string) []ProducedValue {
	// ... unchanged
	var produced []ProducedValue
	if respBody == nil {
		return produced
	}
	if respMap, ok := respBody.(map[string]interface{}); ok {
		if len(respMap) == 0 {
			return produced
		}
		produced = append(produced, f.extractNestedValues(respMap, "", callID)...)
	}
	return produced
}
func (f *Fuzzer) extractNestedValues(data interface{}, basePath string, callID string) []ProducedValue {
	// ... unchanged
	var produced []ProducedValue
	switch v := data.(type) {
	case map[string]interface{}:
		for key, value := range v {
			currentPath := basePath
			if currentPath != "" {
				currentPath += "."
			}
			currentPath += key
			produced = append(produced, f.extractNestedValues(value, currentPath, callID)...)
			if isSimpleValue(value) {
				variableName := f.getVariableName(key, value)
				produced = append(produced, ProducedValue{
					CallID:    callID,
					FieldPath: currentPath,
					Value:     value,
					Variable:  variableName,
					Timestamp: time.Now(),
				})
			}
		}
	case []interface{}:
		for i, item := range v {
			arrayPath := fmt.Sprintf("%s[%d]", basePath, i)
			produced = append(produced, f.extractNestedValues(item, arrayPath, callID)...)
		}
	default:
		if isSimpleValue(data) && basePath != "" {
			variableName := f.getVariableName(basePath, data)
			produced = append(produced, ProducedValue{
				CallID:    callID,
				FieldPath: basePath,
				Value:     data,
				Variable:  variableName,
				Timestamp: time.Now(),
			})
		}
	}
	return produced
}

func (f *Fuzzer) analyzeRealDependencies() map[string]struct {
	producer  ProducedValue
	consumers []ConsumedValue
} {
	// ... unchanged (this is our validator!)
	realChains := make(map[string]struct {
		producer  ProducedValue
		consumers []ConsumedValue
	})

	addConsumer := func(producer ProducedValue, consumer ConsumedValue) {
		chain, exists := realChains[producer.Variable]
		if !exists {
			chain = struct {
				producer  ProducedValue
				consumers []ConsumedValue
			}{producer, []ConsumedValue{}}
		}

		for _, existingConsumer := range chain.consumers {
			if existingConsumer.CallID == consumer.CallID &&
				existingConsumer.FieldPath == consumer.FieldPath &&
				existingConsumer.Type == consumer.Type {
				return
			}
		}

		chain.consumers = append(chain.consumers, consumer)
		realChains[producer.Variable] = chain
	}

	for _, chain := range f.chains {
		for i, consumerCall := range chain.Sequence {
			for j := 0; j < i; j++ {
				producerCall := chain.Sequence[j]
				for _, produced := range producerCall.ProducedValues {
					producedStr := toString(produced.Value)
					if len(producedStr) < 4 || producedStr == "true" || producedStr == "false" {
						continue
					}

					if reqMap, ok := consumerCall.Request.(map[string]interface{}); ok {
						for field, value := range reqMap {
							if fmt.Sprintf("%v", value) == producedStr {
								consumer := ConsumedValue{
									CallID: consumerCall.RequestID, FieldPath: field, SourceID: produced.CallID, Type: "body", Variable: produced.Variable,
								}
								addConsumer(produced, consumer)
							}
						}
					}

					if strings.Contains(consumerCall.Endpoint, producedStr) {
						consumer := ConsumedValue{
							CallID: consumerCall.RequestID, FieldPath: "URL_PATH", SourceID: produced.CallID, Type: "url", Variable: produced.Variable,
						}
						addConsumer(produced, consumer)
					}

					if consumerCall.RequestHeaders != nil {
						for key, values := range consumerCall.RequestHeaders {
							for _, value := range values {
								if strings.Contains(value, producedStr) {
									consumer := ConsumedValue{
										CallID: consumerCall.RequestID, FieldPath: key, SourceID: produced.CallID, Type: "header", Variable: produced.Variable,
									}
									addConsumer(produced, consumer)
								}
							}
						}
					}
				}
			}
		}
	}
	return realChains
}

func (f *Fuzzer) getVariableName(fieldPath string, value interface{}) string {
	// ... (extracts baseName from fieldPath)
	parts := strings.Split(fieldPath, ".")
	baseName := parts[len(parts)-1]
	// ...

	// Convert value to string for comparison
	valueStr := fmt.Sprintf("%v", value)

	// Check if we've already seen this exact value
	if existingVar, exists := f.valueToVariable[valueStr]; exists {
		return existingVar
	}

	// This is a new value, create a new variable
	count := f.fieldCounters[baseName]
	f.fieldCounters[baseName] = count + 1

	var variable string
	if count == 0 {
		variable = fmt.Sprintf("{{.%s}}", baseName)
	} else {
		variable = fmt.Sprintf("{{.%s%d}}", baseName, count)
	}

	// Store the mapping for future use
	f.valueToVariable[valueStr] = variable

	return variable
}

func (f *Fuzzer) recordCall(endpoint string, request interface{}, reqHeaders http.Header, response interface{}, statusCode int, consumedValues map[string]ConsumedValue) {
	// Thread-safe append: ensure global structures are updated under lock.
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.chains) == 0 {
		f.startNewChain()
	}

	// If there's no request ID provided in headers, allocate one atomically.
	var currentRequestID string
	if rid := reqHeaders.Get("X-Request-ID"); rid != "" {
		currentRequestID = rid
	} else {
		currentRequestID = fmt.Sprintf("test-%d", atomic.AddInt64(&f.atomicCounter, 1))
	}

	producedValues := f.extractProducedValues(response, currentRequestID)
	f.producedValues = append(f.producedValues, producedValues...)
	call := APICall{
		Endpoint:       endpoint,
		Request:        request,
		RequestHeaders: reqHeaders,
		Response:       response,
		StatusCode:     statusCode,
		Timestamp:      time.Now(),
		RequestID:      currentRequestID,
		ProducedValues: producedValues,
		ConsumedValues: consumedValues,
	}
	currentChain := &f.chains[len(f.chains)-1]
	currentChain.Sequence = append(currentChain.Sequence, call)
}
func (f *Fuzzer) startNewChain() {
	// ... unchanged
	f.chains = append(f.chains, APIChain{Sequence: []APICall{}})
}
func (f *Fuzzer) PrintChainAnalysis() {
	// ... unchanged
	fmt.Println()
	fmt.Println("✨ REAL API Chain Analysis (Post-Execution Verification) ✨")
	fmt.Println("==========================================================")
	realChains := f.analyzeRealDependencies()
	for variable, chainInfo := range realChains {
		valueStr := fmt.Sprintf("%v", chainInfo.producer.Value)
		if len(valueStr) > 30 {
			valueStr = valueStr[:30] + "..."
		}
		fmt.Printf("🔗 Chain for %s (value: \"%s\")\n", variable, valueStr)
		fmt.Printf("  [PRODUCER] %s (Response Body at '%s')\n",
			chainInfo.producer.CallID, chainInfo.producer.FieldPath)
		for i, consumer := range chainInfo.consumers {
			branch := "├─>"
			if i == len(chainInfo.consumers)-1 {
				branch = "└─>"
			}
			fmt.Printf("    %s [CONSUMER] %s (Request %s at '%s')\n",
				branch, consumer.CallID, strings.ToUpper(consumer.Type), consumer.FieldPath)
		}
		fmt.Println("--------------------")
	}
	totalChains := len(realChains)
	totalConsumers := 0
	for _, chain := range realChains {
		totalConsumers += len(chain.consumers)
	}
	fmt.Printf("📊 Summary: %d REAL dependency chains detected, %d total consumers\n", totalChains, totalConsumers)
	fmt.Println()
}

// Add this function to your fuzzer's main.go

func (f *Fuzzer) SaveChainsAsYAML(outputFile string) {
	log.Printf("Saving chain analysis to %s", outputFile)

	// 1. Get the detected chains from the fuzzer's analysis
	realChains := f.analyzeRealDependencies()
	if len(realChains) == 0 {
		log.Println("No chains detected to save.")
		return
	}

	// 2. Convert fuzzer's internal format to the canonical format
	var canonicalChains []CanonicalChain

	// Sort the variables for consistent output order
	var sortedVars []string
	for v := range realChains {
		sortedVars = append(sortedVars, v)
	}
	sort.Strings(sortedVars)

	for _, variable := range sortedVars {
		chainInfo := realChains[variable]

		// Map producer
		producer := CanonicalProducer{
			RequestID: chainInfo.producer.CallID,
			Part:      "ResponseBody", // Fuzzer only detects response body producers
			Path:      chainInfo.producer.FieldPath,
		}

		// Map consumers
		var consumers []CanonicalConsumer
		for _, c := range chainInfo.consumers {
			consumer := CanonicalConsumer{
				RequestID: c.CallID,
				Part:      capitalize(c.Type), // "body" -> "Body", etc.
				Path:      c.FieldPath,
			}
			// Standardize Part names to match Keploy's convention
			if consumer.Part == "Body" {
				consumer.Part = "RequestBody"
			} else if consumer.Part == "Url" {
				consumer.Part = "RequestURL"
			} else if consumer.Part == "Header" {
				consumer.Part = "RequestHeader"
			}
			consumers = append(consumers, consumer)
		}

		canonicalChains = append(canonicalChains, CanonicalChain{
			VariableName: variable,
			Value:        toString(chainInfo.producer.Value),
			Producer:     producer,
			Consumers:    consumers,
		})
	}

	// 3. Marshal to YAML and save to file
	// Stream-encode to file with a buffered writer to avoid large single allocations
	fOut, err := os.Create(outputFile)
	if err != nil {
		log.Printf("Error creating YAML file: %v", err)
		return
	}
	defer fOut.Close()

	writer := bufio.NewWriterSize(fOut, 1<<20) // 1MB buffer
	encoderData := struct {
		Chains []CanonicalChain `yaml:"chains"`
	}{canonicalChains}

	yamlData, err := yaml.Marshal(&encoderData)
	if err != nil {
		log.Printf("Error marshaling chains to YAML: %v", err)
		return
	}

	if _, err := writer.Write(yamlData); err != nil {
		log.Printf("Error writing YAML data: %v", err)
		return
	}
	if err := writer.Flush(); err != nil {
		log.Printf("Error flushing YAML writer: %v", err)
		return
	}
	log.Printf("Successfully saved %d chains to %s", len(canonicalChains), outputFile)
}

func (f *Fuzzer) SaveChains() {
	// ... unchanged
	file, err := os.Create(f.config.OutputFile)
	if err != nil {
		log.Printf("Error creating output file: %v", err)
		return
	}
	defer file.Close()
	// Use a buffered writer to speed up large JSON writes
	writer := bufio.NewWriterSize(file, 1<<20) // 1MB buffer
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(f.chains); err != nil {
		log.Printf("Error encoding API chains: %v", err)
		return
	}
	if err := writer.Flush(); err != nil {
		log.Printf("Error flushing JSON writer: %v", err)
		return
	}
	log.Printf("Saved %d API chains to %s", len(f.chains), f.config.OutputFile)
}

// capitalize returns s with the first ASCII letter uppercased.
// It's intentionally simple (ASCII only) and avoids use of deprecated strings.Title.
func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
func getMethodFromEndpoint(endpoint string) string {
	// ... unchanged
	switch {
	case endpoint == "/auth", endpoint == "/create", endpoint == "/chain":
		return "POST"
	case strings.HasPrefix(endpoint, "/update/"):
		return "PUT"
	case strings.HasPrefix(endpoint, "/delete/"):
		return "DELETE"
	case strings.HasPrefix(endpoint, "/read/"):
		return "GET"
	case endpoint == "/profile", endpoint == "/list":
		return "GET"
	}
	return "GET"
}
func isSimpleValue(value interface{}) bool {
	// ... unchanged
	switch value.(type) {
	case string, int, float64, bool:
		return true
	default:
		return false
	}
}
func toString(value interface{}) string {
	// ... unchanged
	switch v := value.(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}
