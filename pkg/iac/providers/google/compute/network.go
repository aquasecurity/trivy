package compute

import (
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

type Network struct {
	Metadata types.Metadata
	// Firewall holds only one firewall of the network.
	//
	// Deprecated: Use Firewalls instead.
	Firewall    *Firewall
	Firewalls   []Firewall
	Subnetworks []SubNetwork
}
