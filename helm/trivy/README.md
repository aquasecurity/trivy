# Trivy Scanner

Trivy vulnerability scanner standalone installation.

## TL;DR;

```
$ helm install trivy . --namespace trivy --create-namespace
```

## Introduction

This chart bootstraps a Trivy deployment on a [Kubernetes](http://kubernetes.io) cluster using the
[Helm](https://helm.sh) package manager.

## Prerequisites

- Kubernetes 1.12+
- Helm 3+

## Installing from the Aqua Chart Repository

```
helm repo add aquasecurity https://aquasecurity.github.io/helm-charts/
helm repo update
helm search repo trivy
helm install my-trivy aquasecurity/trivy
```

## Installing the Chart

To install the chart with the release name `my-release`:

```
$ helm install my-release .
```

The command deploys Trivy on the Kubernetes cluster in the default configuration. The [Parameters](#parameters)
section lists the parameters that can be configured during installation.

> **Tip**: List all releases using `helm list`.

## Uninstalling the Chart

To uninstall/delete the `my-release` deployment:

```
$ helm delete my-release
```

The command removes all the Kubernetes components associated with the chart and deletes the release.

## Parameters

The following table lists the configurable parameters of the Trivy chart and their default values.

|                 Parameter             |                                Description                              |    Default     |
|---------------------------------------|-------------------------------------------------------------------------|----------------|
| `image.registry`                      | Image registry                                                          | `docker.io`    |
| `image.repository`                    | Image name                                                              | `aquasec/trivy` |
| `image.tag`                           | Image tag                                                               | `{TAG_NAME}`   |
| `image.pullPolicy`                    | Image pull policy                                                       | `IfNotPresent` |
| `image.pullSecret`                    | The name of an imagePullSecret used to pull trivy image from e.g. Docker Hub or a private registry  | |
| `replicaCount`                        | Number of Trivy Pods to run                                   | `1`            |
| `trivy.debugMode`                     | The flag to enable or disable Trivy debug mode                          | `false` |
| `trivy.gitHubToken`                   | The GitHub access token to download Trivy DB. More info: https://trivy.dev/docs/latest/references/troubleshooting/#github-rate-limiting                          |      |
| `trivy.registryUsername`              | The username used to log in at dockerhub. More info: https://trivy.dev/docs/latest/advanced/private-registries/docker-hub/ |      |
| `trivy.registryPassword`              | The password used to log in at dockerhub. More info: https://trivy.dev/docs/latest/advanced/private-registries/docker-hub/ |      |
| `trivy.registryCredentialsExistingSecret` | Name of Secret containing dockerhub credentials. Alternative to the 2 parameters above, has precedence if set.                    |      |
| `trivy.serviceAccount.annotations`        | Additional annotations to add to the Kubernetes service account resource |     |
| `trivy.skipDBUpdate`                    | The flag to enable or disable Trivy DB downloads from GitHub            | `false`        |
| `trivy.dbRepository`                  | OCI repository to retrieve the trivy vulnerability database from        | `ghcr.io/aquasecurity/trivy-db`        |
| `trivy.cache.redis.enabled`           | Enable Redis as caching backend                                         | `false` |
| `trivy.cache.redis.url`               | Specify redis connection url, e.g. redis://redis.redis.svc:6379         | `` |
| `trivy.cache.redis.ttl`               | Specify redis TTL, e.g. 3600s or 24h                                    | `` |
| `trivy.cache.redis.tls`               | Enable Redis TLS with public certificates. Also enabled when `trivy.cache.redis.tlsSecret.name` is set | `false` |
| `trivy.cache.redis.tlsSecret.name`    | Name of an existing Secret containing Redis TLS certificates. Enables Redis TLS | `` |
| `trivy.cache.redis.tlsSecret.caKey`   | Secret key containing the CA certificate used to verify the Redis server | `ca.crt` |
| `trivy.cache.redis.tlsSecret.certKey` | Optional Secret key containing the client certificate for mTLS (`TRIVY_REDIS_CERT`) | `` |
| `trivy.cache.redis.tlsSecret.keyKey`  | Optional Secret key containing the client private key for mTLS (`TRIVY_REDIS_KEY`) | `` |
| `trivy.serverToken`                   | The token to authenticate Trivy client with Trivy server                | `` |
| `trivy.existingSecret`                | existingSecret if an existing secret has been created outside the chart. Overrides gitHubToken, registryUsername, registryPassword, serverToken | `` |
| `trivy.podAnnotations`                | Annotations for pods created by statefulset                             | `{}` |
| `trivy.extraEnvVars`                  | extraEnvVars to be set on the container                                 | `{}` |
| `trivy.sslCertDir`                    | Can be used to override the system default locations for SSL certificate files directory, example: `/ssl/certs` | `` |
| `extraVolumes`                        | Additional volumes to add to the Trivy pod                              | `[]` |
| `extraVolumeMounts`                   | Additional volumeMounts to add to the Trivy container                   | `[]` |
| `service.name`                        | If specified, the name used for the Trivy service                       |     |
| `service.type`                        | Kubernetes service type                                                 | `ClusterIP` |
| `service.port`                        | Kubernetes service port                                                 | `4954`      |
| `service.sessionAffinity`             | Kubernetes service session affinity                                     | `ClientIP`  |
| `httpProxy`                           | The URL of the HTTP proxy server                                        |     |
| `httpsProxy`                          | The URL of the HTTPS proxy server                                       |     |
| `noProxy`                             | The URLs that the proxy settings do not apply to                        |     |
| `nodeSelector`                        | Node labels for pod assignment                                              |     |
| `affinity`                            | Affinity settings for pod assignment                                              |     |
| `tolerations`                         | Tolerations for pod assignment                                              |     |
| `podAnnotations`                      | Annotations for pods created by statefulset                             | `{}` |

The above parameters map to the env variables defined in [trivy](https://trivy.dev/docs/latest/configuration/#configuration).

Specify each parameter using the `--set key=value[,key=value]` argument to `helm install`.

```
$ helm install my-release . \
       --namespace my-namespace \
       --set "service.port=9090" \
       --set "trivy.vulnType=os\,library"
```

## Storage

This chart uses a PersistentVolumeClaim to reduce the number of database downloads between POD restarts or updates. The storageclass should have the reclaim policy `Retain`.

## Caching

You can specify a Redis server as cache backend. This Redis server has to be already present. You can use the [bitnami chart](https://bitnami.com/stack/redis/helm).
More Information about the caching backends can be found [here](https://trivy.dev/docs/latest/configuration/cache/#scan-cache-backend).

### Redis with TLS

If your Redis server uses TLS with a private CA, such as [GCP MemoryStore for Redis](https://cloud.google.com/memorystore/docs/redis/in-transit-encryption), create a Secret containing the server CA certificate and reference it with `trivy.cache.redis.tlsSecret`:

```bash
kubectl create secret generic trivy-redis-tls --from-file=ca.crt=server_ca.pem
```

```yaml
trivy:
  cache:
    redis:
      enabled: true
      url: "redis://:PASSWORD@10.0.0.3:6378"
      ttl: 24h
      tlsSecret:
        name: trivy-redis-tls
        caKey: ca.crt
```

Setting `tlsSecret.name` enables Redis TLS automatically. With only `caKey` set, the Secret is mounted read-only at `/etc/ssl/redis` and `SSL_CERT_DIR` is set to `/etc/ssl/certs:/etc/ssl/redis` so Trivy trusts the private CA alongside the system CAs; this supports server-authenticated TLS such as GCP MemoryStore.

For mutual TLS, add `tls.crt` and `tls.key` to the Secret and set `certKey` and `keyKey` as well. The Secret is then mounted read-only at `/etc/trivy/redis-tls`, and `TRIVY_REDIS_CA`, `TRIVY_REDIS_CERT`, and `TRIVY_REDIS_KEY` are configured accordingly.

For any other custom files or credentials, mount them with `extraVolumes` and `extraVolumeMounts` and reference them using `trivy.extraEnvVars` (for example `TRIVY_REDIS_CA`, `TRIVY_REDIS_CERT`, or `TRIVY_REDIS_KEY`).
