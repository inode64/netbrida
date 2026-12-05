package fss3900

// AgentState exposes agentState to the tests.
func AgentState(transcript string) (bool, string, error) { return agentState(transcript) }
