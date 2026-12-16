package integration

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	// The tests use an in-memory exporter when needed. Keep runner telemetry
	// settings out of the embedded broker so local runs behave the same as CI.
	for _, key := range []string{"OTEL_TRACES_EXPORTER", "OTEL_LOGS_EXPORTER"} {
		if err := os.Setenv(key, "none"); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}
