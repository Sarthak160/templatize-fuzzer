package internal

import (
	"math/rand/v2"
	"strconv"
	"time"
)

// RandomString generates a random string of specified length
func RandomString(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[rand.IntN(len(charset))]
	}
	return string(b)
}

// GenerateNestedJSON creates a nested JSON structure with the specified depth
func GenerateNestedJSON(depth int, template map[string]interface{}) map[string]interface{} {
	if depth <= 0 {
		return generateLeafData(template)
	}

	result := make(map[string]interface{})
	
	// Add some random fields
	result["id"] = "node_" + strconv.Itoa(rand.IntN(10000))
	result["name"] = RandomString(10)
	result["value"] = rand.Float64() * 1000
	result["timestamp"] = time.Now().Format(time.RFC3339)
	result["active"] = rand.IntN(2) == 1
	
	// Apply template values if provided
	for k, v := range template {
		result[k] = v
	}
	
	// Add nested objects
	if depth > 1 {
		childCount := rand.IntN(3) + 1 // 1-3 children
		children := make([]interface{}, childCount)
		
		for i := 0; i < childCount; i++ {
			children[i] = GenerateNestedJSON(depth-1, template)
		}
		result["children"] = children
	}
	
	return result
}

func generateLeafData(template map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	
	// Basic fields
	result["id"] = "leaf_" + strconv.Itoa(rand.IntN(10000))
	result["value"] = rand.Float64() * 100
	result["flag"] = rand.IntN(2) == 1
	
	// Apply template values if provided
	for k, v := range template {
		result[k] = v
	}
	
	return result
}

// GenerateRandomJSON generates a random JSON object with various data types
func GenerateRandomJSON() map[string]interface{} {
	return map[string]interface{}{
		"string":   RandomString(8),
		"number":   rand.Float64() * 1000,
		"integer":  rand.IntN(1000),
		"boolean":  rand.IntN(2) == 1,
		"null":     nil,
		"array":    []interface{}{rand.IntN(10), rand.IntN(10), rand.IntN(10)},
		"object": map[string]interface{}{
			"nested": RandomString(5),
			"value":  rand.IntN(100),
		},
		"timestamp": time.Now().Format(time.RFC3339),
	}
}