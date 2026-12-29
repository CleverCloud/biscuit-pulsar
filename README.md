<p align="center">
  <img src="docs/logo/biscuit-pulsar.svg" width="470" alt="biscuit-pulsar: internet traffic goes through a Biscuit token and comes out as clean Pulsar lines">
</p>

# Pulsar Biscuit Authentication & Authorization plugins

[![Tests](https://github.com/clevercloud/biscuit-pulsar/actions/workflows/java_ci.yml/badge.svg)](https://github.com/CleverCloud/biscuit-pulsar/actions/workflows/java_ci.yml)

[![Central Version](https://img.shields.io/maven-central/v/com.clever-cloud/biscuit-pulsar)](https://central.sonatype.com/artifact/com.clever-cloud/biscuit-pulsar)

## Requirements

`biscuit-pulsar` needs `protobuf` 3.25.x (the version pinned by both Pulsar and biscuit-java).

Since 4.0.0 the plugins require Pulsar **4.x or 5.x** brokers (they implement the cluster/broker
authorization hooks Pulsar 4.0 introduced, so the classes no longer load on 3.x). They are tested on 4.0.4,
4.0.14, 4.2.5 and 5.0.2.

Run at least Pulsar 4.0.14, 4.2.5 or 5.0.0: earlier brokers have authorization bugs that biscuit tokens cannot
block (October 2026 advisories, see [UPGRADING.md](UPGRADING.md#pulsar-4014-on-the-nodes-october-2026-security-release)).

Upgrading from 3.7.x: follow [UPGRADING.md](UPGRADING.md).

## Configuration

The listed dependencies must be added to the `/lib` of the pulsar folder as jars (Pulsar 4 already ships
`protobuf`, `re2j` and `gson`; the integration tests install these same artifacts, at the versions of `pom.xml`):

- `net.i2p.crypto:eddsa`
- `io.vavr:vavr`
- `org.biscuitsec:biscuit` (biscuit-java)
- `com.clever-cloud:biscuit-pulsar`

We currently are using this script to put libs on pulsar nodes:

```bash
#!/bin/bash

wget -P "pulsar/lib" "https://repo1.maven.org/maven2/net/i2p/crypto/eddsa/0.3.0/eddsa-0.3.0.jar"
wget -P "pulsar/lib" "https://repo1.maven.org/maven2/io/vavr/vavr/0.10.7/vavr-0.10.7.jar"
wget -P "pulsar/lib" "https://repo1.maven.org/maven2/org/biscuitsec/biscuit/4.0.1/biscuit-4.0.1.jar"
wget -P "pulsar/lib" "https://repo1.maven.org/maven2/com/clever-cloud/biscuit-pulsar/<VERSION>/biscuit-pulsar-<VERSION>.jar"
```

For nodes configuration:

In your `broker.conf` | `proxy.conf` | `standalone.conf`:

```bash
# Enable authentication
authenticationEnabled=true

# Authentication provider name list, which is comma separated list of class names
authenticationProviders=com.clevercloud.biscuitpulsar.AuthenticationProviderBiscuit

# Enforce authorization
authorizationEnabled=true

# Authorization provider fully qualified class-name
authorizationProvider=com.clevercloud.biscuitpulsar.AuthorizationProviderBiscuit

### --- Biscuit Authentication Provider --- ###
biscuitPublicRootKey=@@BISCUIT_PUBLIC_ROOT_KEY@@
# support JWT side by side with Biscuit for AuthenticationToken
biscuitSupportJWT=true|false
# biscuit verify run limits before TimeOut
biscuitRunLimitsMaxFacts=1000
biscuitRunLimitsMaxIterations=100
biscuitRunLimitsMaxTimeMillis=30
```

```bash
#!/bin/bash

sed -i -e "s/@@BISCUIT_PUBLIC_ROOT_KEY@@/$1/" broker.conf
sed -i -e "s/@@BISCUIT_PUBLIC_ROOT_KEY@@/$1/" proxy.conf
sed -i -e "s/@@BISCUIT_PUBLIC_ROOT_KEY@@/$1/" standalone.conf
```

## Tokens

A token is authorized when its authority block carries `right("admin")` and every check of its attenuation blocks
holds for the request. For each request the provider adds facts that describe it:

| Fact | When |
|---|---|
| `namespace("tenant", "ns")` | namespace operations and namespace policies |
| `topic("tenant", "ns", "topic")` | topic operations and topic policies; the topic is the logical name, without `-partition-N`, and without its domain, so `persistent://`, `non-persistent://` and `topic://` (scalable) names are the same fact |
| `namespace_operation("…")`, `topic_operation("…")` | the operation, lowercase: `produce`, `consume`, `create_topic`, `retention_write`… |
| `subscription("…")` | requests that name a subscription |
| `time(…)` | always (`set_time()`), for expiry checks |

A lookup also carries `topic_operation("produce")` and `topic_operation("consume")`, so a token that may produce or
consume may look the topic up.

A token without attenuation is a super-user. Typical attenuations (`AuthorizationProviderBiscuitTest#testReadmeExamples`
runs them):

```
// one namespace and every topic in it
check if namespace("tenant", "ns") or topic("tenant", "ns", $topic)

// produce on one topic only
check if topic("tenant", "ns", "orders"), topic_operation("produce")

// consume with one subscription; the lookup that precedes the subscribe names no subscription, so it is allowed
// on its own
check if topic("tenant", "ns", "orders"), topic_operation("lookup")
      or topic("tenant", "ns", "orders"), topic_operation("consume"), subscription("billing")

// expiry
check if time($time), $time <= 2027-01-01T00:00:00Z
```

A token can only be granted what the provider whitelists:

- topic operations: `BiscuitTopicOperation` (produce, consume, lookup, subscriptions, stats, compaction, offload,
  terminate, trim, reading and deleting topic properties, and on Pulsar 5 `migrate_to_scalable`: read
  [UPGRADING.md](UPGRADING.md) before granting it);
- namespace operations: `BiscuitNamespaceOperation` (create, list and delete topics, clear backlog, unsubscribe);
- policies: `<policy>_read` for every policy, `<policy>_write` for those of `BiscuitPolicyOperation`.

Everything else is super-user only: tenants, clusters, brokers, functions, unloading, bundles, writing topic
properties, and the policies left out of the whitelist (replication, offload, the producer, consumer and topic
quotas, scalable-topic auto-scaling…). Commented-out entries in those classes say why some are excluded.

## Permissions

Authorization is carried by the biscuit tokens. Pulsar's own permission management is disabled: every grant
and revoke call (`pulsar-admin namespaces grant-permission`, `topics grant-permission`, subscription
permissions, and the batch calls on topics) answers `405 Method Not Allowed`, including for the cluster root
token. Permission reads still answer.

## Roles

A client authenticated with a biscuit gets the role `biscuit:<revocation id>`: the revocation identifier of
the last block of its token, in lowercase hexadecimal (128 characters). `biscuit inspect <file>`
([biscuit-cli](https://github.com/biscuit-auth/biscuit-cli)) prints the revocation ids of a token: use the last
one where Pulsar wants a role, as in `proxyRoles`.

The token itself is read from the authentication data of each request. Behind a Pulsar proxy it must reach the
broker: set `forwardAuthorizationCredentials=true` in `proxy.conf` and `authenticateOriginalAuthData=true` in
`broker.conf`.

On admin requests a proxy also announces the role of its client to the broker, and both must give a token the
same role. While a cluster moves from 4.0.x, where the role was `biscuit:<token>`, `biscuitAcceptLegacyRole=true`
in `broker.conf` and `biscuitAnnounceLegacyRole=true` in `proxy.conf` keep proxies and brokers of both versions
working together. Both are off by default and meant to be removed afterwards: see [UPGRADING.md](UPGRADING.md).

Block signatures are validated as RFC 8032 defines them.

## Revocation list

Revoked biscuit must have their revocation ids contained in `/etc/biscuit/revocation_list.hex.conf`, one revocation per line in hexadecimals. [Here is an example](https://raw.githubusercontent.com/CleverCloud/biscuit-pulsar/master/src/test/resources/revocation_list.hex.conf).
The list is read at startup, and applied at authentication and at authorization.

## Usage

```java
PulsarClient client = PulsarClient.builder()
    .authentication(new AuthenticationToken("<BISCUIT_b64 or JWT>"))
    .serviceUrl("pulsar://localhost:6650")
    .build();
```

## Development

```bash
# unit tests + integration tests (a real Pulsar broker via Testcontainers, needs Docker) + build
mvn clean install

# integration tests against another broker image (CI runs 4.0.4, 4.0.14, 4.2.5 and 5.0.2;
# ScalableTopicIT runs on 5.x images only)
mvn clean install -Dpulsar.image=apachepulsar/pulsar:5.0.2

# unit tests only
mvn clean install -DskipITs

# build without tests
mvn clean install -Dmaven.test.skip=true
```

## Publish

### Release process

```bash
mvn versions:set -DnewVersion=<NEW-VERSION>
```

Commit and tag the version. Then push and create a **GitHub release**.

Publishing to Maven Central (through the Sonatype Central Portal) is **automatically triggered by creating a
GitHub release**, by the `deploy_to_central.yml` workflow.

```bash
mvn versions:set -DnewVersion=<NEW-VERSION With Minor +1 and -SNAPSHOT>
```

Commit and push.

### GitHub Actions Requirements

Publish requires following secrets:

* `CENTRAL_USERNAME` the Sonatype Central Portal token username
* `CENTRAL_TOKEN` the Sonatype Central Portal token password
* `CENTRAL_GPG_SECRET_KEY` the gpg private key used to sign packages
* `CENTRAL_GPG_SECRET_KEY_PASSWORD` the gpg private key password

These are stored in GitHub organisation's secrets.
