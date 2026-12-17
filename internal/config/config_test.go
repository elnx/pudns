package config

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	content, err := os.ReadFile("testdata/test.hcl")
	if err != nil {
		t.Error(err)
	}

	c, err := Parse(content, "testdata/test.hcl")
	if err != nil {
		t.Error(err)
	}

	t.Logf("%+v", c)
}
