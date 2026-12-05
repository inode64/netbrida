package catalog_test

import (
	"os"
	"testing"

	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
)

// The example configuration names a family of every device type; each must exist in the catalog.
func TestExampleConfigurationFamiliesExist(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile("../../examples/netbrida.yaml")
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}

	err = functions.CheckFamilies(cfg)
	if err != nil {
		t.Fatal(err)
	}
}
