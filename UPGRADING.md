# Upgrading

## From 4.1.x to 4.2.0

On Pulsar 5.0 and later, a biscuit may now grant `migrate_to_scalable` (PIP-475: `POST
/admin/v2/scalable/{tenant}/{namespace}/{topic}/migrate`), which was super-user only. Like every whitelisted
operation, a token that is not restricted by a `topic_operation` check gets it: a tenant's token can then migrate
the topics it can reach. The migration cannot be undone, terminates the regular topic (v4 producers fail with
`TopicTerminatedError`; with `?force=true` even while they are connected), and is not coordinated across
geo-replicated clusters. To keep it out of a tenant's token, attenuate that token with:

```
check if topic_operation($op), $op != "migrate_to_scalable" or namespace_operation($op)
```

Only on tenant tokens: super-user requests (tenants, clusters, brokers, functions, and the super-user fallback of
every other request) carry neither fact, so this check would refuse them all to an admin token.

Changing the auto split/merge policy of a scalable topic or namespace (`scalable_topic_auto_scale_write`, the
`autoScalePolicy` endpoints) stays super-user only: Pulsar lets that override replace the broker's
`scalableTopicMaxSegments` rather than capping it. Reading it (`scalable_topic_auto_scale_read`) is allowed.

A biscuit may also grant `get_replicated_subscription_status`, the read of the replicated-subscription status
it could already set (`set_replicated_subscription_status`): tokens that may set it can now read it back. It may grant `trim_topic` too (`POST …/trim`), which deletes at once
the ledgers that every subscription has consumed and that retention no longer keeps, as the broker does on its own. And it may grant `delete_metadata`, the removal of a topic property (`DELETE
…/properties`); writing one (`update_metadata`) stays super-user only, because Pulsar lets it overwrite the
reserved `pulsar.topic.epoch` property, and a value that is not a number keeps the topic from loading again.

Topic-level grants that non-biscuit roles (JWT, grants made before this provider) hold on the regular topic are
copied to the scalable topic by Pulsar's default provider, as without this plugin.

A token scoped to a topic keeps its rights on the scalable topic: the `topic(...)` fact carries tenant, namespace
and name, not the domain, so `persistent://t/ns/x` and `topic://t/ns/x` are the same fact. 4.x brokers never ask
for the operation; nothing changes on them.

## From 4.0.x to 4.1.0

4.1.0 changes the role of a client authenticated with a biscuit. Until 4.0.x the role was `biscuit:<token>`. From
4.1.0 it is `biscuit:<revocation id>`: the revocation identifier of the token's last block, in lowercase
hexadecimal. The authorization provider reads the token from the authentication data of the connection or of the
HTTP request, and refuses a request whose authentication data does not carry the token the role names.

Block signatures are validated as RFC 8032 defines them. Tokens produced by Biscuit libraries are unaffected.

### Before you upgrade

1. **`proxyRoles`**. If `broker.conf` lists the proxy as `proxyRoles=biscuit:<token of the proxy>`, it must
   list the new role of that token. `biscuit inspect <file>` ([biscuit-cli](https://github.com/biscuit-auth/biscuit-cli))
   prints one revocation id per block: take the one of the last block.

   ```
   proxyRoles=biscuit:<revocation id of the last block of the proxy's token>
   ```

   During a rolling upgrade, list both forms, separated by a comma, and remove the old one once every node
   runs 4.1.0. Do the same wherever a role is compared with a fixed value: the `adminRoles` of a tenant,
   `superUserRoles`, a tool of yours that reads roles. An entry written as `biscuit:<token>` no longer matches
   its client.

2. **Behind a Pulsar proxy, the client's token must reach the broker**: `forwardAuthorizationCredentials=true`
   in `proxy.conf` and `authenticateOriginalAuthData=true` in `broker.conf`. From 4.1.0 a broker
   needs the client's token to authorize it: without these settings it refuses
   the client and logs `the authentication data does not carry the biscuit of role [biscuit:…]`.

   If a cluster does not have them yet, set them while it still runs 4.0.x, on every proxy first and then on
   every broker, before the first jar changes. They cannot follow the jar node by node: a broker that
   authenticates the original data refuses the clients of a proxy that does not forward it, and a 4.0.x broker
   that does not authenticate it cannot read the role a 4.1.0 proxy gives its clients.

3. **A proxy and a broker on different versions refuse the admin requests between them**, unless told
   otherwise. A proxy forwards an admin (HTTP) request with its client's token, and announces the role it gave
   that client in the `X-Original-Principal` header. The broker refuses the request unless it gives the same
   token the same role, and 4.0.x and 4.1.0 do not. Two settings, both off by default, bridge a rolling
   upgrade. Neither changes the binary protocol, where each node computes roles for itself.

   | Setting | File | What it does | Remove it when |
   |---|---|---|---|
   | `biscuitAcceptLegacyRole=true` | `broker.conf` | A request announced as `biscuit:<token>` keeps that role, if it is the role of the token the request carries. A broker cannot tell a proxy from a client that sends the header itself: such a client only names itself, but its token is then in the role again, and so in the broker's logs, as before 4.1.0. | No proxy runs 4.0.x or sets `biscuitAnnounceLegacyRole`. |
   | `biscuitAnnounceLegacyRole=true` | `proxy.conf` | Clients that authenticate over HTTP are announced as `biscuit:<token>`, which a 4.0.x broker expects and a 4.1.0 broker accepts with the setting above. | Every broker runs 4.1.0. |

   `biscuitAcceptLegacyRole` applies to the requests a proxy announces that way, and `biscuitAnnounceLegacyRole` to
   every client that authenticates over HTTP on that node, which includes its WebSocket clients. Binary
   connections, and the topic stats that name them, are not concerned. Earlier versions ignore both settings, so
   they can be written before the jar changes.

   Under either setting a node keeps the role a proxy announces, when it is one of the two roles of the token
   the request carries: a broker given `biscuitAnnounceLegacyRole` by mistake still serves the proxies of
   both versions.

### Rolling upgrade

Upgraded this way, a cluster keeps answering its clients and its admin requests at every step.

1. **Configuration before the jar, or in the same restart; never after.** The two settings of item 2 above
   are already on every node. On every broker: both forms in
   `proxyRoles`, and `biscuitAcceptLegacyRole=true`. On every proxy: `biscuitAnnounceLegacyRole=true`. A
   broker that starts on 4.1.0 without the new `proxyRoles` entry refuses every client of the proxies, and a
   node that starts on 4.1.0 without its setting refuses the admin requests it shares with 4.0.x nodes.
2. **Replace the jar and restart the nodes one at a time, in any order.** A proxy and a broker that share a
   host can restart together.
3. **Once every broker runs 4.1.0**, remove `biscuitAnnounceLegacyRole` and restart the proxies.
4. **Once no proxy announces the legacy role**, remove `biscuitAcceptLegacyRole` and the `biscuit:<token>`
   entry of `proxyRoles`, and restart the brokers. Do it as soon as step 3 is done: until then any client can
   ask a broker for the role `biscuit:<token>` over HTTP, which puts its token back in the logs.

Steps 3 and 4 are two passes, even where a proxy and a broker restart together: a broker that no longer
accepts the legacy role refuses the admin requests of every proxy that still announces it.

Where every broker is upgraded before any proxy, `biscuitAnnounceLegacyRole` is not needed: leave it out of
step 1 and skip step 3.

### Upgrade a node

Replace `biscuit-pulsar-4.0.x.jar` with `biscuit-pulsar-4.1.0.jar` in `pulsar/lib`; the other jars are
unchanged. Restart the node, then check that its log names the clients of the binary protocol as `biscuit:`
followed by 128 hexadecimal characters. A node started with one of the two settings above says so in a `WARN` line at startup.

### What changes for users

Nothing for the clients: they send the same tokens and get the same rights. One exception: the statistics
endpoints of the WebSocket service (`proxy-stats`) no longer authorize a token passed as `?token=`; send it in
the `Authorization` header. Producing, consuming and reading over WebSocket with `?token=` work as before.

Once the two rolling-upgrade settings are removed, logs and topic stats show `biscuit:<revocation id>`. That id is the one to add to
`/etc/biscuit/revocation_list.hex.conf` to revoke the token it names and every token attenuated from it.

### After the upgrade

Upgrade every broker and proxy, and any other process that authenticates clients with the plugin, such as a
standalone WebSocket proxy or function worker. Then remove the rolling-upgrade settings, in the
order of steps 3 and 4 above. Once that is done, renew the tokens issued before the upgrade and revoke the old
ones.

### Roll back

Put the 4.0.x jar back, and the previous `proxyRoles` if you removed it.

During a rolling upgrade, a node can go back to 4.0.x at any time up to step 3. Later, undo the steps in
reverse order before the jar goes back:

- after step 4, first put `biscuitAcceptLegacyRole=true` and the `biscuit:<token>` entry of `proxyRoles` back
  on every broker, and restart them: without it they refuse the admin requests of a proxy that is back on
  4.0.x, or that announces the legacy role again;
- after step 3, set `biscuitAnnounceLegacyRole=true` on the proxies again, and restart them, before a broker
  goes back: a 4.0.x broker refuses the admin requests of a proxy that announces the new role.

## From 4.0.3 to 4.0.4

4.0.4 has the same code as 4.0.3. Its pom no longer declares `mockito-core` (and through it `byte-buddy`) as
a compile dependency: it was missing its test scope since 3.x, so applications using the client class pulled
Mockito in. An exclusion of it can go; code that used Mockito without declaring it must now declare it. On the nodes, replacing the jar is
optional; the other jars and the configuration are unchanged.

## From 4.0.1 to 4.0.3 or 4.0.4

4.0.2 was tagged but never reached Maven Central: use 4.0.4.

4.0.3 has the same code as 4.0.1. It is built against Pulsar 4.2.5 instead of 4.2.4, and ships the
documentation for Pulsar 4.0.14 below. On the nodes, replacing `biscuit-pulsar-4.0.1.jar` with
`biscuit-pulsar-4.0.4.jar` is optional; the other jars and the configuration are unchanged.

```bash
wget -P "pulsar/lib" "https://repo1.maven.org/maven2/com/clever-cloud/biscuit-pulsar/4.0.4/biscuit-pulsar-4.0.4.jar"
```

Applications using the client class: the artifact now depends on `pulsar-client` 4.2.5.

## Pulsar 4.0.14 on the nodes (October 2026 security release)

Pulsar 4.0.14 fixes broker-side authorization bugs that biscuit tokens cannot block, because the broker either
does not call the authorization provider or calls it with the wrong question. On Pulsar 4.0.13 and earlier:

- [CVE-2026-105937](https://pulsar.apache.org/security/CVE-2026-105937/): a token allowed `create_topic` in its
  own namespace can create a shadow topic of a topic in any other tenant, read its retained messages and delete
  its ledgers.
- [CVE-2026-105934](https://pulsar.apache.org/security/CVE-2026-105934/): a token allowed to produce or consume
  on a partitioned topic can truncate it, skipping every subscription's backlog and deleting old ledgers.
- [CVE-2026-105926](https://pulsar.apache.org/security/CVE-2026-105926/): any valid token can read the schema
  of any topic, or register a new schema version on it, through the binary protocol.

The plugin does not change: keep `biscuit-pulsar-4.0.1.jar` (or 4.0.4) and the other jars, and the configuration.
The 4.0.1, 4.0.3 and 4.0.4 jars pass the integration tests on Pulsar 4.0.14, 4.2.5 and 5.0.0.

### Before you upgrade

Shadow topics are disabled by default from 4.0.14 (`enableShadowTopics=false`): the broker no longer creates or
loads them. While the nodes still run the old version, look for topics that have a shadow source:

```bash
for tenant in $(pulsar-admin tenants list); do
  for ns in $(pulsar-admin namespaces list "$tenant"); do
    for topic in $(pulsar-admin topics list "$ns" | grep '^persistent://'); do
      source=$(pulsar-admin topics get-shadow-source "$topic" 2>/dev/null)
      [ -n "$source" ] && [ "$source" != "null" ] && echo "$topic <- $source"
    done
  done
done
```

A shadow topic whose source is in another tenant was probably created through CVE-2026-105937: read the
source tenant's data as exposed, and delete the shadow topic after the upgrade. If you use shadow topics on
purpose, set `enableShadowTopics=true` in `broker.conf` on every broker; a shadow source in another tenant then
requires the super-user.

### Upgrade a node

Upgrade the brokers to Pulsar 4.0.14 one at a time, the usual way, and the proxies if they run Pulsar 4.0.x.
Check the plugin's lines in the log at startup, as in step 4 of [From 3.7.x to 4.0.x](#upgrade-a-node-2).

### What changes for users

- **Schemas over the binary protocol**: reading a topic's schema needs the right to look it up, so to produce
  to it or consume from it; registering a schema needs `produce` on the topic. Clients that use the topic
  already have these rights.
- **Truncating a partitioned topic** needs the super-user, as truncating a non-partitioned topic already did.
- **Shadow topics** answer `405 Shadow topics are disabled`, unless `enableShadowTopics` is on.

## From 4.0.0 to 4.0.1

4.0.1 stops managing Pulsar's own permissions, because authorization is carried by the biscuit tokens. Every
grant and revoke call is refused with `405 Method Not Allowed`, even for the cluster root token: namespace,
topic and subscription permissions, and the batch calls on topics. Permission reads still answer, and deleting
a topic no longer touches Pulsar's permission store. Biscuit tokens, rights and configuration are unchanged.

### Before you upgrade

Check that no Pulsar permission is stored. Biscuit tokens ignore these permissions, but a stored grant still
authorizes a non-biscuit role, such as a JWT when `biscuitSupportJWT` is on, and 4.0.1 cannot revoke it.

```bash
pulsar-admin namespaces permissions <tenant>/<namespace>
pulsar-admin namespaces subscription-permission <tenant>/<namespace>
pulsar-admin topics permissions persistent://<tenant>/<namespace>/<topic>
```

If one of them lists a role, revoke it while the node still runs 4.0.0:

```bash
pulsar-admin namespaces revoke-permission <tenant>/<namespace> --role <role>
pulsar-admin namespaces revoke-subscription-permission <tenant>/<namespace> --subscription <subscription> --role <role>
pulsar-admin topics revoke-permission persistent://<tenant>/<namespace>/<topic> --role <role>
```

### Upgrade a node

Stop the node, replace `biscuit-pulsar-4.0.0.jar` with `biscuit-pulsar-4.0.1.jar` in `pulsar/lib`, and start it.
The other jars and the configuration stay as they are.

```bash
wget -P "pulsar/lib" "https://repo1.maven.org/maven2/com/clever-cloud/biscuit-pulsar/4.0.1/biscuit-pulsar-4.0.1.jar"
```

## From 3.6.x to 4.0.x

Follow [From 3.7.x to 4.0.x](#from-37x-to-40x) below, with these differences, which came with 3.7.0:

- **Java 21 at runtime.** 3.6.x is built for Java 17; 3.7.0 and later are class file 65. On an older JRE
  the node crash-loops on `UnsupportedClassVersionError`, so move the node to Java 21 first. 3.6.x runs on
  Java 21 too, so that step can be done on its own.
- **Token signatures are checked when a client connects.** 3.6.x only parsed the token at authentication
  and verified its signature later, at authorization, so a token with a bad signature could connect and was
  refused on its first authorized operation. It is now refused at connection. Valid tokens are not affected.
- **Consumers restricted to a subscription work.** A token whose checks name a subscription was refused by
  3.6.x; it now authorizes that subscription. Tokens without a subscription check behave as before.
- **Permission reads answer.** 3.6.x had none, so Pulsar Manager's permission views failed.
- **Different protobuf jar.** 3.6.x installed `protobuf-java-3.16.3.jar`, not `protobuf-java-3.25.0.jar`. It
  must be removed too, or it stays in `pulsar/lib` next to Pulsar 4's own protobuf.
- The other jars to remove are the same, with `biscuit-pulsar-3.6.1.jar` in place of `biscuit-pulsar-3.7.1.jar`.

## From 3.7.x to 4.0.x

4.0.x changes what must be installed on the Pulsar nodes, and requires Pulsar 4.x. Tokens, rights and
configuration keys are unchanged, so nodes can be upgraded one at a time. Go straight to 4.0.4, unless a
Pulsar permission is stored (step 4 below).

Everything below applies to every node where the plugin is installed: brokers, and proxies if their
`proxy.conf` uses it.

### Before you start

1. **Run Pulsar 4.x.** 4.0.0 does not load on Pulsar 3.x brokers (`NoClassDefFoundError` at startup).
   If your nodes are still on 3.x, upgrade Pulsar first and keep plugin 3.7.1: the 3.7.1 jars load and
   authorize correctly on Pulsar 4.
2. **Check the revocation list file.** `/etc/biscuit/revocation_list.hex.conf` must exist on every node,
   even empty. Without it the node fails to start with a `NullPointerException` in `loadRevocationList`.
   This was already true in 3.7.1.
3. **Review the run limits.** 4.0.0 is the first version that reads these settings. Earlier versions
   ignored them and always used 1000 facts, 100 iterations and 20 ms.

   ```bash
   biscuitRunLimitsMaxFacts=1000
   biscuitRunLimitsMaxIterations=100
   biscuitRunLimitsMaxTimeMillis=30
   ```

   A key that is absent or blank keeps its old default. A value you set, such as the 30 ms from the
   README's example, now takes effect. If authorization times out, it is denied.
4. **Check for stored Pulsar permissions**, with the commands of [From 4.0.0 to 4.0.1](#before-you-upgrade-1).
   3.7.1 accepted grants but could not revoke namespace or topic grants, and 4.0.1 refuses both. If one is stored, upgrade to 4.0.0
   first, revoke it there, then move to 4.0.4.

### Upgrade a node

1. Stop the node.
2. In `pulsar/lib`, remove the jars installed for 3.7.x or 3.6.x:
   - `biscuit-pulsar-3.7.1.jar` (or `biscuit-pulsar-3.6.1.jar`)
   - the biscuit-java jar: `biscuit-3.0.1.jar`, or `biscuit-java-*.jar` if it came from the old README script
   - `vavr-0.10.3.jar`
   - `protobuf-java-3.25.0.jar` (`protobuf-java-3.16.3.jar` from 3.6.x). Pulsar 4 ships its own protobuf.
     Keep Pulsar's jar, whose name starts with `com.google.protobuf-`.

   `eddsa-0.3.0.jar` is unchanged and can stay.
3. Install the 4.0.x jars:

   ```bash
   wget -P "pulsar/lib" "https://repo1.maven.org/maven2/io/vavr/vavr/0.10.7/vavr-0.10.7.jar"
   wget -P "pulsar/lib" "https://repo1.maven.org/maven2/org/biscuitsec/biscuit/4.0.1/biscuit-4.0.1.jar"
   wget -P "pulsar/lib" "https://repo1.maven.org/maven2/com/clever-cloud/biscuit-pulsar/4.0.4/biscuit-pulsar-4.0.4.jar"
   ```

4. Start the node and check its log for these lines:

   ```text
   com.clevercloud.biscuitpulsar.AuthorizationProviderBiscuit - Biscuit authorization run limits: maxFacts=1000, maxIterations=100, maxTime=PT0.03S
   org.apache.pulsar.broker.authorization.AuthorizationService - com.clevercloud.biscuitpulsar.AuthorizationProviderBiscuit has been loaded.
   com.clevercloud.biscuitpulsar.AuthenticationProviderBiscuit - Loaded revocation list with 0 item(s).
   ```

   The run limits line is new in 4.0.x, so it confirms the new jar is loaded and shows the limits in effect.
5. Call the admin API with the cluster root token before moving to the next node:

   ```bash
   curl -H "Authorization: Bearer $ROOT_BISCUIT" http://<node>:8080/admin/v2/clusters
   ```

### What changes for users

- **Tenant tokens**: no change. The rights vocabulary and the operation whitelists are the same as in 3.7.1.
- **Pulsar permission management** (grant and revoke on namespaces, topics and subscriptions, and the batch
  calls on topics) answers `405` from 4.0.1. Authorization is carried by the biscuit tokens.
- **Cluster, broker and tenant operations** remain super-user only.

### Roll back

Stop the node, put the 3.7.1 jars back, including `protobuf-java-3.25.0.jar` if you had it, and restart.
From 3.6.x, put back `biscuit-pulsar-3.6.1.jar` and `protobuf-java-3.16.3.jar` instead.
There is no data or metadata migration.

### Applications using the client class

`AuthenticationBiscuit` is unchanged. The artifact now depends on `org.biscuitsec:biscuit` 4.0.1 and
`pulsar-client` 4.2.5 (4.2.4 up to 4.0.1), so align your own Pulsar client version or exclude it. Java 21 is required, as
since 3.7.0.
