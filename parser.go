package main

func Deduplicate(input []string) []string {
	seen := make(map[string]struct{})
	var result []string
	for _, item := range input {
		if _, ok := seen[item]; !ok {
			seen[item] = struct{}{}
			result = append(result, item)
		}
	}
	return result
}
