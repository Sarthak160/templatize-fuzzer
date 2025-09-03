package main

import (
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

// --- Data Structures ---

type APICall struct {
	Endpoint       string      `json:"endpoint"`
	Request        interface{} `json:"request,omitempty"`
	RequestHeaders http.Header `json:"request_headers,omitempty"`
	Response       interface{} `json:"response,omitempty"`
	StatusCode     int         `json:"status_code"`
	Timestamp      time.Time   `json:"timestamp"`
	RequestID      string      `json:"request_id"`
}

type APIChain struct {
	PlanName string    `json:"plan_name,omitempty"`
	Sequence []APICall `json:"sequence"`
}

// --- API Plan Definition (Templates) ---

type APIPlan struct {
	Name        string
	Description string
	Steps       []PlanStep
}

type PlanStep struct {
	Endpoint string
	Method   string
	Produce  map[string]string // Key: variable name (e.g., "authToken"), Value: JSON path (e.g., "token")
	Consume  []ConsumptionRule
}

type ConsumptionRule struct {
	Variable string // The name of the variable to use (e.g., "authToken")
	Type     string // "url", "header", or "body"
	Target   string // Placeholder for url, header name, or body JSON key
}

// --- Pre-Execution Planning Structures ---

type ExecutionChain struct {
	PlanName string
	Calls    []*PlannedCall
}

type PlannedCall struct {
	RequestID            string
	Step                 PlanStep
	IntendedConsumptions []ConsumptionLink
}

type ConsumptionLink struct {
	ProducerRequestID string // e.g., "test-1"
	ProducerPath      string // e.g., "user.id"
	ConsumerRule      ConsumptionRule
}

// Pre-defined API Plans
var apiPlans = []APIPlan{
	// (Your apiPlans structs remain exactly the same)
	{
		Name:        "Full Item Lifecycle",
		Description: "Creates an item, reads it, updates it, and finally deletes it.",
		Steps: []PlanStep{
			{Endpoint: "/auth", Method: "POST", Produce: map[string]string{"authToken": "token", "userId": "user.id"}},
			{
				Endpoint: "/create",
				Method:   "POST",
				Produce:  map[string]string{"itemId": "id"},
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}, {Variable: "userId", Type: "body", Target: "owner"}},
			},
			{
				Endpoint: "/read/{itemId}",
				Method:   "GET",
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}, {Variable: "itemId", Type: "url", Target: "{itemId}"}},
			},
			{
				Endpoint: "/update/{itemId}",
				Method:   "PUT",
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}, {Variable: "itemId", Type: "url", Target: "{itemId}"}},
			},
			{
				Endpoint: "/delete/{itemId}",
				Method:   "DELETE",
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}, {Variable: "itemId", Type: "url", Target: "{itemId}"}},
			},
		},
	},
	{
		Name:        "Complex Data Creation",
		Description: "Creates an item and then uses its ID to generate a more complex, chained data structure.",
		Steps: []PlanStep{
			{Endpoint: "/auth", Method: "POST", Produce: map[string]string{"authToken": "token"}},
			{
				Endpoint: "/create",
				Method:   "POST",
				Produce:  map[string]string{"parentId": "id"},
				Consume:  []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}},
			},
			{
				Endpoint: "/chain",
				Method:   "POST",
				Produce:  map[string]string{"chainId": "generated.metadata.request_id"},
				Consume: []ConsumptionRule{
					{Variable: "authToken", Type: "header", Target: "Authorization"},
					{Variable: "parentId", Type: "body", Target: "template.parent_id"},
				},
			},
		},
	},
	{
		Name:        "Profile Check",
		Description: "Logs in and immediately fetches user profile.",
		Steps: []PlanStep{
			{Endpoint: "/auth", Method: "POST", Produce: map[string]string{"authToken": "token"}},
			{Endpoint: "/profile", Method: "GET", Consume: []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}}},
			{Endpoint: "/list", Method: "GET", Consume: []ConsumptionRule{{Variable: "authToken", Type: "header", Target: "Authorization"}}},
		},
	},
}

// --- Fuzzer Engine ---

type FuzzerConfig struct {
	ServerURL  string
	TotalPlans int
	MaxNesting int
	Timeout    time.Duration
}

type Fuzzer struct {
	config       FuzzerConfig
	httpClient   *http.Client
	requestCount *atomic.Int64
	executedLog  []APICall // Shared log of all executed calls, sorted by timestamp later
	logMutex     sync.Mutex
	chains       []APIChain
	chainsMutex  sync.Mutex
}

func main() {

	serverURL := flag.String("url", "http://localhost:8080", "Server URL")
	totalPlans := flag.Int("calls", 10, "Total number of API Plans to execute concurrently") // Clarified help text
	maxNesting := flag.Int("nesting", 8, "Maximum nesting level for JSON generation")
	timeout := flag.Duration("timeout", 60*time.Second, "HTTP request timeout")
	outputFile := flag.String("output", "api_chains.json", "Output file for API chains JSON log")
	outputYamlFile := flag.String("output-yaml", "fuzzer_chains.yaml", "Output file for chain analysis in YAML format")
	flag.Parse()

	config := FuzzerConfig{
		ServerURL:  *serverURL,
		TotalPlans: *totalPlans,
		MaxNesting: *maxNesting,
		Timeout:    *timeout,
	}

	fuzzer := NewFuzzer(config)
	fuzzer.Run()

	analysis := fuzzer.AnalyzeDependencies()
	fuzzer.PrintChainAnalysis(analysis)
	fuzzer.SaveChainsAsYAML(analysis, *outputYamlFile)
	fuzzer.SaveChainsLog(*outputFile)
}

func NewFuzzer(config FuzzerConfig) *Fuzzer {
	return &Fuzzer{
		config:       config,
		httpClient:   &http.Client{Timeout: config.Timeout},
		requestCount: &atomic.Int64{},
		executedLog:  make([]APICall, 0),
		logMutex:     sync.Mutex{},
	}
}

// --- NEW Run Function: Plan -> Log -> Execute ---
func (f *Fuzzer) Run() {
	log.Println("--- Phase 1: Generating Execution Plans ---")

	executionChains := make([]*ExecutionChain, f.config.TotalPlans)
	for i := 0; i < f.config.TotalPlans; i++ {
		planTemplate := apiPlans[i%len(apiPlans)]
		executionChains[i] = f.generateExecutionChain(&planTemplate)
	}

	log.Println("\n--- Phase 2: Logging Intended Chains ---")
	for _, execChain := range executionChains {
		f.logIntendedChains(execChain)
	}

	log.Println("\n--- Phase 3: Executing Plans Concurrently ---")
	var wg sync.WaitGroup
	for _, execChain := range executionChains {
		wg.Add(1)
		go f.executeChain(&wg, execChain)
	}

	log.Println("Waiting for all API plans to complete...")
	wg.Wait()
	log.Println("All API plans have finished execution.")
}

// generateExecutionChain creates a concrete, runnable plan with pre-assigned IDs.
func (f *Fuzzer) generateExecutionChain(plan *APIPlan) *ExecutionChain {
	execChain := &ExecutionChain{
		PlanName: plan.Name,
		Calls:    make([]*PlannedCall, len(plan.Steps)),
	}

	// Map of: variableName -> {producerRequestID, producerPath}
	producedVars := make(map[string]struct{ id, path string })

	for i, step := range plan.Steps {
		// Pre-assign a unique, global request ID to this step
		requestID := fmt.Sprintf("test-%d", f.requestCount.Add(1))

		plannedCall := &PlannedCall{
			RequestID:            requestID,
			Step:                 step,
			IntendedConsumptions: make([]ConsumptionLink, 0),
		}

		// Determine the intended consumptions for this call
		for _, rule := range step.Consume {
			if producer, ok := producedVars[rule.Variable]; ok {
				link := ConsumptionLink{
					ProducerRequestID: producer.id,
					ProducerPath:      producer.path,
					ConsumerRule:      rule,
				}
				plannedCall.IntendedConsumptions = append(plannedCall.IntendedConsumptions, link)
			}
		}

		// Record the variables this call will produce for subsequent steps
		for varName, jsonPath := range step.Produce {
			producedVars[varName] = struct{ id, path string }{requestID, jsonPath}
		}

		execChain.Calls[i] = plannedCall
	}
	return execChain
}

// logIntendedChains prints the pre-calculated dependency graph.
func (f *Fuzzer) logIntendedChains(execChain *ExecutionChain) {
	fmt.Println("📜 Intended API Chain Plan")
	fmt.Println("===========================")
	fmt.Printf("📝 Plan Name: %s\n\n", execChain.PlanName)

	// Map of: producerRequestID.producerPath -> list of consumers
	chains := make(map[string][]string)
	producers := make(map[string]string)

	for _, call := range execChain.Calls {
		for _, link := range call.IntendedConsumptions {
			producerKey := fmt.Sprintf("%s at '%s'", link.ProducerRequestID, link.ProducerPath)
			producers[producerKey] = "" // Just to have a set of unique producers

			consumerStr := fmt.Sprintf("%s (Request %s at '%s')", call.RequestID, strings.ToUpper(link.ConsumerRule.Type), link.ConsumerRule.Target)
			chains[producerKey] = append(chains[producerKey], consumerStr)
		}
	}

	if len(chains) == 0 {
		fmt.Println("  (This plan has no internal dependencies)")
	}

	var sortedProducers []string
	for p := range producers {
		sortedProducers = append(sortedProducers, p)
	}
	sort.Strings(sortedProducers)

	for _, producerKey := range sortedProducers {
		consumers := chains[producerKey]
		fmt.Printf("🔗 Chain from [PRODUCER] %s\n", producerKey)
		for i, consumerStr := range consumers {
			branch := "├─>"
			if i == len(consumers)-1 {
				branch = "└─>"
			}
			fmt.Printf("    %s [CONSUMER] %s\n", branch, consumerStr)
		}
		fmt.Println("--------------------")
	}
	fmt.Println("===========================")
}

// executeChain runs a pre-planned execution chain.
func (f *Fuzzer) executeChain(wg *sync.WaitGroup, execChain *ExecutionChain) {
	defer wg.Done()
	log.Printf("Starting execution of Plan: %s", execChain.PlanName)

	// Local state for this specific execution run
	producedValues := make(map[string]interface{})

	for _, plannedCall := range execChain.Calls {
		reqBody := make(map[string]interface{})
		endpoint := plannedCall.Step.Endpoint
		authToken := ""

		// Consume values based on the pre-planned links
		for _, link := range plannedCall.IntendedConsumptions {
			value, ok := producedValues[link.ConsumerRule.Variable]
			if !ok {
				log.Printf("Plan '%s' broken: variable '%s' not found during execution of %s", execChain.PlanName, link.ConsumerRule.Variable, plannedCall.RequestID)
				return
			}
			valueStr := toString(value)
			rule := link.ConsumerRule

			switch rule.Type {
			case "url":
				endpoint = strings.Replace(endpoint, rule.Target, valueStr, 1)
			case "header":
				if rule.Target == "Authorization" {
					authToken = "Bearer " + valueStr
				}
			case "body":
				pathParts := strings.Split(rule.Target, ".")
				current := reqBody
				for i, part := range pathParts {
					if i == len(pathParts)-1 {
						current[part] = value
					} else {
						if _, exists := current[part]; !exists {
							current[part] = make(map[string]interface{})
						}
						current = current[part].(map[string]interface{})
					}
				}
			}
		}

		// Generate the rest of the body
		if (plannedCall.Step.Method == "POST" || plannedCall.Step.Method == "PUT") && plannedCall.Step.Endpoint != "/auth" {
			reqBody = internal.GenerateNestedJSON(f.config.MaxNesting, reqBody)
		} else if plannedCall.Step.Endpoint == "/auth" {
			reqBody = internal.GenerateRandomJSON()
		}

		// Execute the call
		var bodyForRequest interface{} = reqBody
		if plannedCall.Step.Method == "GET" || plannedCall.Step.Method == "DELETE" || len(reqBody) == 0 {
			bodyForRequest = nil
		}
		respBody, statusCode, reqHeaders := f.doRequestPrePlanned(plannedCall.RequestID, plannedCall.Step.Method, endpoint, bodyForRequest, authToken)

		// Record the executed call
		call := APICall{
			RequestID: plannedCall.RequestID, Endpoint: endpoint, Request: bodyForRequest, RequestHeaders: reqHeaders,
			Response: respBody, StatusCode: statusCode, Timestamp: time.Now(),
		}
		f.logMutex.Lock()
		f.executedLog = append(f.executedLog, call)
		f.logMutex.Unlock()

		if statusCode < 200 || statusCode >= 300 {
			log.Printf("Plan '%s' step %s failed with status %d. Stopping plan.", execChain.PlanName, plannedCall.RequestID, statusCode)
			return
		}

		// Produce values for the next step
		if respMap, ok := respBody.(map[string]interface{}); ok {
			for varName, jsonPath := range plannedCall.Step.Produce {
				if val, found := getValueByPath(respMap, jsonPath); found {
					producedValues[varName] = val
				}
			}
		}
	}
	log.Printf("Finished execution of Plan: %s", execChain.PlanName)
}

// doRequestPrePlanned is a variant that takes a pre-assigned request ID.
func (f *Fuzzer) doRequestPrePlanned(requestID, method, endpoint string, body interface{}, authToken string) (interface{}, int, http.Header) {
	// ... (This is the same as the old doRequest, but it doesn't increment the atomic counter)
	url := f.config.ServerURL + endpoint
	var req *http.Request
	var err error
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			log.Printf("Error marshaling request body: %v", err)
			return nil, 0, nil
		}
		req, err = http.NewRequest(method, url, strings.NewReader(string(jsonBody)))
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
		req.Header.Set("Authorization", authToken)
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
		return nil, resp.StatusCode, requestHeaders
	}
	return respBody, resp.StatusCode, requestHeaders
}

// --- Analysis and Output (Post-Execution) ---

type AnalysisResult struct {
	Chains map[string]struct { // Key is variable name
		Producer  APICall
		ProdPath  string
		Value     interface{}
		Consumers []struct {
			Call APICall
			Path string
			Type string
		}
	}
}

func (f *Fuzzer) AnalyzeDependencies() AnalysisResult {
	log.Println("Starting dependency analysis on collected API calls...")
	f.chainsMutex.Lock()
	defer f.chainsMutex.Unlock()

	// Flatten all calls from all plans into a single sequence, then sort by timestamp
	allCalls := make([]APICall, 0)
	for _, chain := range f.chains {
		allCalls = append(allCalls, chain.Sequence...)
	}
	sort.Slice(allCalls, func(i, j int) bool {
		return allCalls[i].Timestamp.Before(allCalls[j].Timestamp)
	})

	// Build a map of all produced values for fast lookup
	type ProducerInfo struct {
		CallIndex int
		Call      APICall
		Path      string
		Value     interface{}
	}
	producedValueMap := make(map[string]ProducerInfo)

	for callIdx, call := range allCalls {
		if respMap, ok := call.Response.(map[string]interface{}); ok {
			var extract func(data map[string]interface{}, path string)
			extract = func(data map[string]interface{}, path string) {
				for k, v := range data {
					currentPath := path
					if currentPath != "" {
						currentPath += "."
					}
					currentPath += k

					if isSimpleValue(v) {
						valStr := toString(v)
						if _, exists := producedValueMap[valStr]; !exists {
							producedValueMap[valStr] = ProducerInfo{
								CallIndex: callIdx, Call: call, Path: currentPath, Value: v,
							}
						}
					} else if nestedMap, ok := v.(map[string]interface{}); ok {
						extract(nestedMap, currentPath)
					}
				}
			}
			extract(respMap, "")
		}
	}

	// Find consumptions
	analysis := AnalysisResult{Chains: make(map[string]struct {
		Producer  APICall
		ProdPath  string
		Value     interface{}
		Consumers []struct {
			Call APICall
			Path string
			Type string
		}
	})}

	var findConsumptions func(data interface{}, path string, consumerCallIdx int, consumerCall APICall)
	findConsumptions = func(data interface{}, path string, consumerCallIdx int, consumerCall APICall) {
		switch v := data.(type) {
		case map[string]interface{}:
			for k, val := range v {
				currentPath := path
				if currentPath != "" {
					currentPath += "."
				}
				currentPath += k
				findConsumptions(val, currentPath, consumerCallIdx, consumerCall)
			}
		case []interface{}:
			for i, item := range v {
				currentPath := fmt.Sprintf("%s[%d]", path, i)
				findConsumptions(item, currentPath, consumerCallIdx, consumerCall)
			}
		default:
			if isSimpleValue(data) {
				valStr := toString(data)
				if pInfo, exists := producedValueMap[valStr]; exists && pInfo.CallIndex < consumerCallIdx {
					varName := getVariableName(pInfo.Path, pInfo.Value)
					chain := analysis.Chains[varName]
					if chain.Producer.RequestID == "" {
						chain.Producer = pInfo.Call
						chain.ProdPath = pInfo.Path
						chain.Value = pInfo.Value
					}
					chain.Consumers = append(chain.Consumers, struct {
						Call APICall
						Path string
						Type string
					}{consumerCall, path, "body"})
					analysis.Chains[varName] = chain
				}
			}
		}
	}

	for consumerCallIdx, consumerCall := range allCalls {
		if consumerCall.Request != nil {
			findConsumptions(consumerCall.Request, "", consumerCallIdx, consumerCall)
		}
		// ... (omitting URL and Header analysis for brevity, but it would go here)
	}

	return analysis
}

func (f *Fuzzer) PrintChainAnalysis(analysis AnalysisResult) {
	fmt.Println("\n✨ Verified API Chain Analysis ✨")
	fmt.Println("================================")

	// Sort variable names for consistent output
	var sortedVars []string
	for k := range analysis.Chains {
		sortedVars = append(sortedVars, k)
	}
	sort.Strings(sortedVars)

	for _, varName := range sortedVars {
		chain := analysis.Chains[varName]
		valueStr := toString(chain.Value)
		if len(valueStr) > 40 {
			valueStr = valueStr[:37] + "..."
		}
		fmt.Printf("🔗 Chain for {{.%s}} (value: \"%s\")\n", varName, valueStr)
		fmt.Printf("  [PRODUCER] %s (Response Body at '%s')\n", chain.Producer.RequestID, chain.ProdPath)

		for i, consumer := range chain.Consumers {
			branch := "├─>"
			if i == len(chain.Consumers)-1 {
				branch = "└─>"
			}
			fmt.Printf("    %s [CONSUMER] %s (Request %s at '%s')\n", branch, consumer.Call.RequestID, strings.ToUpper(consumer.Type), consumer.Path)
		}
		fmt.Println("--------------------")
	}
	fmt.Printf("📊 Summary: %d verified dependency chains found.\n\n", len(analysis.Chains))
}

type CanonicalChain struct {
	VariableName string              `yaml:"variable_name"`
	Value        string              `yaml:"value"`
	Producer     CanonicalProducer   `yaml:"producer"`
	Consumers    []CanonicalConsumer `yaml:"consumers"`
}

type CanonicalProducer struct {
	RequestID string `yaml:"request_id"`
	Part      string `yaml:"part"`
	Path      string `yaml:"path"`
}

type CanonicalConsumer struct {
	RequestID string `yaml:"request_id"`
	Part      string `yaml:"part"`
	Path      string `yaml:"path"`
}

func (f *Fuzzer) SaveChainsAsYAML(analysis AnalysisResult, outputFile string) {
	log.Printf("Saving chain analysis to %s", outputFile)
	var canonicalChains []CanonicalChain

	var sortedVars []string
	for k := range analysis.Chains {
		sortedVars = append(sortedVars, k)
	}
	sort.Strings(sortedVars)

	for _, varName := range sortedVars {
		chain := analysis.Chains[varName]
		var consumers []CanonicalConsumer
		for _, c := range chain.Consumers {
			consumers = append(consumers, CanonicalConsumer{
				RequestID: c.Call.RequestID,
				Part:      "RequestBody", // Simplified for this example
				Path:      c.Path,
			})
		}
		canonicalChains = append(canonicalChains, CanonicalChain{
			VariableName: "{{" + varName + "}}",
			Value:        toString(chain.Value),
			Producer:     CanonicalProducer{RequestID: chain.Producer.RequestID, Part: "ResponseBody", Path: chain.ProdPath},
			Consumers:    consumers,
		})
	}

	yamlData, err := yaml.Marshal(&struct {
		Chains []CanonicalChain `yaml:"chains"`
	}{canonicalChains})
	if err != nil {
		log.Printf("Error marshaling chains to YAML: %v", err)
		return
	}
	err = os.WriteFile(outputFile, yamlData, 0644)
	if err != nil {
		log.Printf("Error writing YAML file: %v", err)
	}
}

func (f *Fuzzer) SaveChainsLog(outputFile string) {
	f.chainsMutex.Lock()
	defer f.chainsMutex.Unlock()
	file, err := os.Create(outputFile)
	if err != nil {
		log.Printf("Error creating output file: %v", err)
		return
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(f.chains); err != nil {
		log.Printf("Error encoding API chains: %v", err)
	}
	log.Printf("Saved %d API plan execution logs to %s", len(f.chains), outputFile)
}

// --- Helper Functions ---
func getValueByPath(data map[string]interface{}, path string) (interface{}, bool) {
	// ... (implementation is the same)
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

func toString(value interface{}) string {
	// ... (implementation is the same)
	if value == nil {
		return ""
	}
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
		return fmt.Sprintf("%v", value)
	}
}

func isSimpleValue(value interface{}) bool {
	// ... (implementation is the same)
	switch value.(type) {
	case string, int, float64, bool, json.Number:
		return true
	default:
		return false
	}
}

// A global map for variable naming to ensure uniqueness across the whole run
var (
	varNameCounters = make(map[string]int)
	varNameMutex    = sync.Mutex{}
)

func getVariableName(basePath string, value interface{}) string {
	// ... (this can be a simplified global helper now)
	parts := strings.Split(basePath, ".")
	baseName := parts[len(parts)-1]
	baseName = strings.Split(baseName, "[")[0] // clean array indices

	varNameMutex.Lock()
	defer varNameMutex.Unlock()

	count := varNameCounters[baseName]
	varNameCounters[baseName] = count + 1
	if count == 0 {
		return baseName
	}
	return fmt.Sprintf("%s%d", baseName, count)
}
