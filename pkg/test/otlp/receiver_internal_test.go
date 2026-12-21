package otlp

import (
	"errors"
	"fmt"
	"testing"
)

// fatalRecorder records the message of Fatalf and does not stop the test.
type fatalRecorder struct {
	testing.TB

	message string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.message = fmt.Sprintf(format, args...)
}

func TestMustSucceed(t *testing.T) {
	recorder := &fatalRecorder{TB: t}

	mustSucceed(recorder, nil, "reading")

	if recorder.message != "" {
		t.Errorf("got %q without an error", recorder.message)
	}

	mustSucceed(recorder, errors.New("no file"), "reading") //nolint:err113

	if recorder.message != "reading: no file" {
		t.Errorf("got %q, want %q", recorder.message, "reading: no file")
	}
}
