package rl_handle

// Bound histories independently from the ingress queue. Eviction loses only heuristic evidence.
const detectorStateLimit = 4096

func makeRoom[K comparable, V any](state map[K]V, key K) {
	if _, present := state[key]; present || len(state) < detectorStateLimit {
		return
	}
	for old := range state {
		delete(state, old)
		return
	}
}
