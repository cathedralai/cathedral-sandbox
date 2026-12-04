package main

import "time"

// Tests start hotels and drain them at once; the production window after a
// broker start (lend.go restartCreateWindow) is for TestDrainRightAfterAStartIsUnknown.
func init() { restartCreateWindow = func() time.Duration { return 0 } }
