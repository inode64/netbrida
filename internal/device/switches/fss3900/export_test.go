package fss3900

// AgentState exposes agentState to the tests.
func AgentState(transcript string) (bool, string, error) { return agentState(transcript) }

// ClockLine exposes clockLine to the tests.
func ClockLine(transcript string) (string, error) { return clockLine(transcript) }
