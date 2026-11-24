# norma

The agent runtime sudex is built on: a copy of the norma SDK, v0.4.11, licensed under
the Apache License 2.0 ([LICENSE](LICENSE)). Credits are in the repository's
[NOTICE](../NOTICE).

Changes from the original:

- Import paths changed to `sudex/norma/...`. Every changed file says so in its first line.
- Only the packages sudex uses are included. The command, the examples, and the
  `coordinator` and `subagent` packages were left out.

- Two tests use sudex in their sample values.
- Four files were reformatted with gofmt.
- A run's time budget can be paused while a tool call waits for a human: the `runclock`
  package and `harness/approval_wait_test.go` are new, and `harness/query.go` and
  `agentcore/agentcore.go` use it (`HardDeadline` is a new option).
- Three tests fail in the original. `TestDoStreamHonorsConfiguredRetries` did not set the HTTP
  client and now does. `TestAdaptiveGrowthTracksTheWindow` and
  `TestSuppressionReleaseFitsInsideTheWindow` describe a pacing weakness in `noa` (experimental,
  off by default) and are skipped; its behaviour is unchanged.

The copy does not update on its own. Check the original for security fixes from time to time.
