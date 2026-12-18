//go:build conformance

package main

import (
	"os"
	"testing"

	acmetest "github.com/cert-manager/cert-manager/test/acme"

	"github.com/escabe/cert-manager-mijn-host/pkg/solver"
)

var zone = os.Getenv("TEST_ZONE_NAME")

func TestRunsSuite(t *testing.T) {
	if zone == "" {
		t.Skip("TEST_ZONE_NAME not set; skipping live DNS-01 conformance suite")
	}

	fixture := acmetest.NewFixture(
		solver.New(),
		acmetest.SetResolvedZone(zone),
		acmetest.SetAllowAmbientCredentials(false),
		acmetest.SetManifestPath("testdata/mijn-host"),
	)

	fixture.RunConformance(t)
}
