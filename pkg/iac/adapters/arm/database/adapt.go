package database

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/azure/database"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/azure"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func Adapt(deployment azure.Deployment) database.Database {
	return database.Database{
		MSSQLServers:      adaptMSSQLServers(deployment),
		MariaDBServers:    adaptMariaDBServers(deployment),
		MySQLServers:      adaptMySQLServers(deployment),
		PostgreSQLServers: adaptPostgreSQLServers(deployment),
	}
}

const mysqlServerType = "Microsoft.DBforMySQL/servers"

func adaptMySQLServers(deployment azure.Deployment) (mysqlDbServers []database.MySQLServer) {
	for _, resource := range deployment.GetResourcesByType(mysqlServerType) {
		mysqlDbServers = append(mysqlDbServers, adaptMySQLServer(resource, deployment))
	}
	if rules := orphanFirewallRules(deployment, mysqlServerType); len(rules) > 0 {
		mysqlDbServers = append(mysqlDbServers, database.MySQLServer{
			Metadata: iacTypes.NewUnmanagedMetadata(),
			Server:   orphanage(rules),
		})
	}
	for _, resource := range deployment.GetResourcesByType(mysqlFlexibleServerType) {
		mysqlDbServers = append(mysqlDbServers, adaptMySQLFlexibleServer(resource, deployment))
	}
	return mysqlDbServers
}

func adaptMySQLServer(resource azure.Resource, deployment azure.Deployment) database.MySQLServer {
	return database.MySQLServer{
		Metadata: resource.Metadata,
		Server: database.Server{
			Metadata:                  resource.Metadata,
			EnableSSLEnforcement:      resource.Properties.GetMapValue("sslEnforcement").AsBoolValue(false, resource.Metadata),
			MinimumTLSVersion:         resource.Properties.GetMapValue("minimalTlsVersion").AsStringValue("TLSEnforcementDisabled", resource.Metadata),
			EnablePublicNetworkAccess: resource.Properties.GetMapValue("publicNetworkAccess").AsBoolValue(false, resource.Metadata),
			FirewallRules:             adaptFirewallRules(resource, deployment),
		},
	}
}

func adaptMySQLFlexibleServer(resource azure.Resource, deployment azure.Deployment) database.MySQLServer {
	firewallRules := adaptFlexibleFirewallRules(deployment.GetChildResources(resource, firewallRulesType))
	configs := deployment.GetChildResources(resource, configurationsType)
	params := parseFlexibleServerParameters(configs, resource.Metadata, "tls_version")

	return database.MySQLServer{
		Metadata: resource.Metadata,
		Server: database.Server{
			Metadata:                  resource.Metadata,
			EnableSSLEnforcement:      params.requireSecureTransport,
			MinimumTLSVersion:         params.tlsVersion,
			EnablePublicNetworkAccess: adaptFlexibleServerPublicNetworkAccess(resource),
			FirewallRules:             firewallRules,
		},
	}
}
