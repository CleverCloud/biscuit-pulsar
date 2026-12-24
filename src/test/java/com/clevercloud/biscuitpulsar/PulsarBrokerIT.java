package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.client.admin.GrantTopicPermissionOptions;
import org.apache.pulsar.client.admin.PulsarAdmin;
import org.apache.pulsar.client.admin.PulsarAdminException;
import org.apache.pulsar.client.admin.RevokeTopicPermissionOptions;
import org.apache.pulsar.client.api.Consumer;
import org.apache.pulsar.client.api.Message;
import org.apache.pulsar.client.api.Producer;
import org.apache.pulsar.client.api.PulsarClient;
import org.apache.pulsar.client.api.PulsarClientException;
import org.apache.pulsar.client.api.Schema;
import org.apache.pulsar.common.policies.data.AuthAction;
import org.apache.pulsar.common.policies.data.TenantInfo;
import org.biscuitsec.biscuit.token.Biscuit;
import org.biscuitsec.biscuit.token.RevocationIdentifier;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testcontainers.containers.PulsarContainer;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.namespaceFact;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.topicVariableFact;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Runs the built jar inside a real Pulsar standalone broker (Testcontainers) with both providers
 * enabled, and drives it through the admin and client APIs with biscuits, the way operators and
 * tenants do. The broker image comes from {@code -Dpulsar.image} (CI runs a matrix), the jars
 * dropped into the broker's {@code lib/} are exactly the ones the README lists.
 */
public class PulsarBrokerIT {
    private static final Logger log = LoggerFactory.getLogger(PulsarBrokerIT.class);

    private static final String TENANT = "tenantIT";
    private static final String NAMESPACE = TENANT + "/ns";
    private static final String OTHER_NAMESPACE = TENANT + "/other";
    private static final String TOPIC = "persistent://" + NAMESPACE + "/topic";
    private static final String OTHER_TOPIC = "persistent://" + OTHER_NAMESPACE + "/topic";
    /** WebSocket producers have no schema: they get a topic of their own, away from the typed clients of {@link #TOPIC}. */
    private static final String WEBSOCKET_TOPIC = TOPIC + "-websocket";

    private static final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();
    private static PulsarContainer pulsar;
    private static String adminToken;
    private static String tenantToken;
    /** Scoped like {@link #tenantToken}, for the WebSocket client. */
    private static String webSocketToken;
    private static String revokedToken;

    @BeforeClass
    public static void startBroker() throws Exception {
        Biscuit root = support.adminBiscuit();
        String tenantScope = "check if " + namespaceFact(TENANT, "ns") + " or " + topicVariableFact(TENANT, "ns");
        Biscuit tenant = support.attenuate(root, tenantScope);
        // attenuated from the tenant's token and not from the root: see BiscuitTestSupport.attenuate
        webSocketToken = support.attenuate(tenant, tenantScope).serialize_b64url();
        Biscuit revoked = support.adminBiscuit();
        adminToken = root.serialize_b64url();
        tenantToken = tenant.serialize_b64url();
        revokedToken = revoked.serialize_b64url();
        String revocationList = revoked.revocation_identifiers().stream().map(RevocationIdentifier::toHex).collect(Collectors.joining("\n")) + "\n";

        pulsar = broker(support, adminToken, revocationList);
        pulsar.start();

        try (PulsarAdmin admin = admin(adminToken)) {
            admin.tenants().createTenant(TENANT, TenantInfo.builder().allowedClusters(Set.of("standalone")).build());
            admin.namespaces().createNamespace(NAMESPACE);
            admin.namespaces().createNamespace(OTHER_NAMESPACE);
            admin.topics().createNonPartitionedTopic(TOPIC);
            admin.topics().createNonPartitionedTopic(OTHER_TOPIC);
            admin.topics().createNonPartitionedTopic(WEBSOCKET_TOPIC);
        }
    }

    /**
     * A standalone broker of the image under test, not started yet, with the built jar and both providers, which
     * trusts the root key of {@code support} and whose own client is {@code adminToken}.
     */
    static PulsarContainer broker(BiscuitTestSupport support, String adminToken, String revocationList) throws Exception {
        String image = System.getProperty("pulsar.image", "apachepulsar/pulsar:4.0.4");
        log.info("Starting {} with biscuit-pulsar from {}", image, System.getProperty("biscuitPulsar.jar"));
        PulsarContainer pulsar = new PulsarContainer(DockerImageName.parse(image).asCompatibleSubstituteFor("apachepulsar/pulsar"))
                .withEnv("PULSAR_PREFIX_authenticationEnabled", "true")
                .withEnv("PULSAR_PREFIX_authenticationProviders", AuthenticationProviderBiscuit.class.getName())
                .withEnv("PULSAR_PREFIX_authorizationEnabled", "true")
                .withEnv("PULSAR_PREFIX_authorizationProvider", AuthorizationProviderBiscuit.class.getName())
                .withEnv("PULSAR_PREFIX_webSocketServiceEnabled", "true")
                .withEnv(brokerConf(AuthenticationProviderBiscuit.CONF_BISCUIT_PUBLIC_ROOT_KEY), support.publicKeyHex())
                .withEnv(brokerConf(AuthenticationProviderBiscuit.CONF_BISCUIT_SUPPORT_JWT), "false")
                // the values the README recommends, distinct from the built-in 20 ms so the wiring is observable
                .withEnv(brokerConf(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_FACTS), "1000")
                .withEnv(brokerConf(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_ITERATIONS), "100")
                .withEnv(brokerConf(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME), "30")
                // the broker's own client (system topics, standalone bootstrap) authenticates with the root token
                .withEnv("PULSAR_PREFIX_brokerClientAuthenticationPlugin", "org.apache.pulsar.client.impl.auth.AuthenticationToken")
                .withEnv("PULSAR_PREFIX_brokerClientAuthenticationParameters", "token:" + adminToken)
                .withCopyToContainer(Transferable.of(revocationList.getBytes(StandardCharsets.UTF_8)), "/etc/biscuit/revocation_list.hex.conf")
                .withLogConsumer(new Slf4jLogConsumer(log).withPrefix("pulsar"))
                // Testcontainers' default readiness probe is an unauthenticated GET on the admin API, which
                // Pulsar's authentication filter answers with 401 once authentication is on
                .waitingFor(Wait.forHttp("/admin/v2/clusters").forPort(PulsarContainer.BROKER_HTTP_PORT)
                        .withHeader("Authorization", "Bearer " + adminToken)
                        .forResponsePredicate("[\"standalone\"]"::equals)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        for (Path jar : brokerLibJars()) {
            pulsar.withCopyFileToContainer(MountableFile.forHostPath(jar), "/pulsar/lib/" + jar.getFileName());
        }
        return pulsar;
    }

    /** The env var Pulsar's apply-config-from-env.py turns into {@code key=value} in standalone.conf. */
    static String brokerConf(String key) {
        return "PULSAR_PREFIX_" + key;
    }

    /** The plugin jar plus the dependencies Pulsar 4 does not ship (see the README's install script). */
    private static List<Path> brokerLibJars() throws Exception {
        Path jar = Path.of(System.getProperty("biscuitPulsar.jar"));
        try (Stream<Path> libs = Files.list(Path.of(System.getProperty("biscuitPulsar.lib")))) {
            return Stream.concat(Stream.of(jar), libs.filter(p -> p.toString().endsWith(".jar"))).collect(Collectors.toList());
        }
    }

    @AfterClass
    public static void stopBroker() {
        if (pulsar != null) {
            pulsar.stop();
        }
    }

    private static PulsarAdmin admin(String token) throws PulsarClientException {
        return PulsarAdmin.builder().serviceHttpUrl(pulsar.getHttpServiceUrl()).authentication(new AuthenticationBiscuit(token)).build();
    }

    private static PulsarClient client(String token) throws PulsarClientException {
        return PulsarClient.builder().serviceUrl(pulsar.getPulsarBrokerUrl()).authentication(new AuthenticationBiscuit(token)).build();
    }

    /**
     * Whether the broker serves an admin GET sent the way a Pulsar proxy forwards one: with the token of its
     * client, and in {@code X-Original-Principal} the role the proxy gave that client. Pulsar answers a refusal
     * with 401 or 403, depending on its version and on the endpoint.
     */
    static boolean servedBehindAProxy(PulsarContainer pulsar, String path, String token, String originalPrincipal) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(pulsar.getHttpServiceUrl() + path)).header("Authorization", "Bearer " + token);
        if (originalPrincipal != null) {
            request.header("X-Original-Principal", originalPrincipal);
        }
        try (HttpClient http = HttpClient.newHttpClient()) {
            int status = http.send(request.GET().build(), HttpResponse.BodyHandlers.discarding()).statusCode();
            assertTrue("GET " + path + " answered " + status, Set.of(200, 401, 403).contains(status));
            return status == 200;
        }
    }

    /**
     * Produces one message on {@code topic} through the broker's WebSocket service and returns its answer. The
     * token goes in the {@code token} query parameter, which is all a browser can do, or in the
     * {@code Authorization} header. A refused handshake fails the returned exception chain with a
     * {@link WebSocketHandshakeException}.
     */
    private static String webSocketProduce(String topic, String token, boolean inQuery) throws Exception {
        String uri = pulsar.getHttpServiceUrl().replaceFirst("^http", "ws") + "/ws/v2/producer/" + topic.replace("://", "/")
                + (inQuery ? "?token=" + token : "");
        CompletableFuture<String> answer = new CompletableFuture<>();
        WebSocket.Listener listener = new WebSocket.Listener() {
            private final StringBuilder text = new StringBuilder();

            @Override
            public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                text.append(data);
                if (last) {
                    answer.complete(text.toString());
                }
                return WebSocket.Listener.super.onText(webSocket, data, last);
            }

            @Override
            public void onError(WebSocket webSocket, Throwable error) {
                answer.completeExceptionally(error);
            }
        };
        try (HttpClient http = HttpClient.newHttpClient()) {
            WebSocket.Builder builder = http.newWebSocketBuilder();
            if (!inQuery) {
                builder.header("Authorization", "Bearer " + token);
            }
            WebSocket socket = builder.buildAsync(URI.create(uri), listener).get(30, TimeUnit.SECONDS);
            socket.sendText("{\"payload\":\"aGVsbG8=\"}", true).get(30, TimeUnit.SECONDS);
            try {
                return answer.get(30, TimeUnit.SECONDS);
            } finally {
                socket.abort();
            }
        }
    }

    /**
     * The WebSocket service authorizes a client on the request itself: the provider finds the token in the query
     * string or in the {@code Authorization} header.
     */
    @Test
    public void webSocketClientIsAuthorizedWithItsTokenInTheQueryOrInAHeader() throws Exception {
        for (boolean inQuery : List.of(true, false)) {
            String answer = webSocketProduce(WEBSOCKET_TOPIC, webSocketToken, inQuery);
            assertTrue(answer, answer.contains("\"result\":\"ok\""));

            ExecutionException refused = assertThrows(ExecutionException.class, () -> webSocketProduce(OTHER_TOPIC, webSocketToken, inQuery));
            assertTrue(String.valueOf(refused.getCause()), refused.getCause() instanceof WebSocketHandshakeException);
            ExecutionException revoked = assertThrows(ExecutionException.class, () -> webSocketProduce(WEBSOCKET_TOPIC, revokedToken, inQuery));
            assertTrue(String.valueOf(revoked.getCause()), revoked.getCause() instanceof WebSocketHandshakeException);
        }
    }

    /** The role 4.1.0 gives to the client that presents {@code token}. */
    static String role(BiscuitTestSupport support, String token) throws Exception {
        List<RevocationIdentifier> ids = Biscuit.from_b64url(token, support.root.public_key()).revocation_identifiers();
        return "biscuit:" + ids.get(ids.size() - 1).toHex().toLowerCase(Locale.ROOT);
    }

    /**
     * Pulsar refuses a proxied admin request unless the broker gives its token the role the proxy announces. A
     * proxy still on 4.0.x announces {@code biscuit:<token>}: refused, unless the broker is told to accept it
     * ({@link LegacyRoleIT}).
     */
    @Test
    public void proxyAnnouncingTheLegacyRoleIsRefusedByDefault() throws Exception {
        // a super-user request: Pulsar compares the two roles where it authorizes, and listing clusters is open to every client
        String cluster = "/admin/v2/clusters/standalone";
        assertTrue(servedBehindAProxy(pulsar, cluster, adminToken, null));
        assertTrue(servedBehindAProxy(pulsar, cluster, adminToken, role(support, adminToken)));
        assertFalse(servedBehindAProxy(pulsar, cluster, adminToken, "biscuit:" + adminToken));
    }

    @Test
    public void runLimitsFromBrokerConfAreApplied() {
        assertTrue(pulsar.getLogs(), pulsar.getLogs().contains("Biscuit authorization run limits: maxFacts=1000, maxIterations=100, maxTime=PT0.03S"));
    }

    @Test
    public void rootTokenIsSuperUser() throws Exception {
        try (PulsarAdmin admin = admin(adminToken)) {
            assertEquals(List.of("standalone"), admin.clusters().getClusters());
            admin.clusters().getCluster("standalone");
            admin.brokers().getActiveBrokers("standalone");
            admin.namespaces().setOffloadThreshold(NAMESPACE, 1024);
            assertEquals(1024, admin.namespaces().getOffloadThreshold(NAMESPACE));
        }
    }

    /** Authorization is carried by biscuits: Pulsar's own permission store is never written, even by the root token. */
    @Test
    public void permissionManagementIsRefusedEvenForTheRootToken() throws Exception {
        try (PulsarAdmin admin = admin(adminToken)) {
            List<ThrowingRunnable> writes = List.of(
                    () -> admin.namespaces().grantPermissionOnNamespace(NAMESPACE, "someone", Set.of(AuthAction.produce)),
                    () -> admin.topics().grantPermission(TOPIC, "someone", Set.of(AuthAction.produce)),
                    () -> admin.namespaces().grantPermissionOnTopics(List.of(GrantTopicPermissionOptions.builder().topic(TOPIC).role("someone").actions(Set.of(AuthAction.produce)).build())),
                    () -> admin.namespaces().grantPermissionOnSubscription(NAMESPACE, "it", Set.of("someone")),
                    () -> admin.namespaces().revokePermissionsOnNamespace(NAMESPACE, "someone"),
                    () -> admin.topics().revokePermissions(TOPIC, "someone"),
                    () -> admin.namespaces().revokePermissionOnTopics(List.of(RevokeTopicPermissionOptions.builder().topic(TOPIC).role("someone").build())),
                    () -> admin.namespaces().revokePermissionOnSubscription(NAMESPACE, "it", "someone"));
            for (ThrowingRunnable write : writes) {
                PulsarAdminException.NotAllowedException refused = assertThrows(PulsarAdminException.NotAllowedException.class, write);
                assertTrue(refused.getMessage(), refused.getMessage().contains("permission management is disabled"));
            }

            assertTrue(admin.namespaces().getPermissions(NAMESPACE).isEmpty());
            assertTrue(admin.topics().getPermissions(TOPIC).isEmpty());
            assertTrue(admin.namespaces().getPermissionOnSubscription(NAMESPACE).isEmpty());

            // deleting a partitioned topic no longer involves the permission store
            String partitioned = TOPIC + "-partitioned";
            admin.topics().createPartitionedTopic(partitioned, 2);
            admin.topics().deletePartitionedTopic(partitioned);
        }
    }

    @Test
    public void tenantTokenIsScopedToItsNamespace() throws Exception {
        try (PulsarAdmin tenant = admin(tenantToken)) {
            tenant.topics().createNonPartitionedTopic(TOPIC + "-created-by-tenant");
            // offload policy: readable by the tenant, writable by the super-user only (see README, and axo's
            // storage-policies endpoint which writes thresholds with the cluster root token)
            tenant.namespaces().getOffloadThreshold(NAMESPACE);

            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.topics().createNonPartitionedTopic(OTHER_TOPIC + "-created-by-tenant"));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.namespaces().setOffloadThreshold(NAMESPACE, 2048));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.clusters().getCluster("standalone"));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.brokers().getActiveBrokers("standalone"));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.tenants().getTenants());
        }
    }

    @Test
    public void tenantTokenProducesAndConsumesInItsNamespaceOnly() throws Exception {
        try (PulsarClient client = client(tenantToken)) {
            try (Consumer<String> consumer = client.newConsumer(Schema.STRING).topic(TOPIC).subscriptionName("it").subscribe();
                 Producer<String> producer = client.newProducer(Schema.STRING).topic(TOPIC).create()) {
                producer.send("hello");
                Message<String> message = consumer.receive(30, TimeUnit.SECONDS);
                assertEquals("hello", message.getValue());
                consumer.acknowledge(message);
            }
            assertThrows(PulsarClientException.AuthorizationException.class, () -> client.newProducer(Schema.STRING).topic(OTHER_TOPIC).create());
            assertThrows(PulsarClientException.AuthorizationException.class, () -> client.newConsumer(Schema.STRING).topic(OTHER_TOPIC).subscriptionName("it").subscribe());
        }
    }

    /**
     * The role of a biscuit client is the revocation id of the last block of its token, in topic stats and in the log.
     */
    @Test
    public void roleIsTheRevocationIdOfTheLastBlock() throws Exception {
        String tenantRole = role(support, tenantToken);

        try (PulsarClient client = client(tenantToken); PulsarAdmin tenant = admin(tenantToken)) {
            try (Consumer<String> consumer = client.newConsumer(Schema.STRING).topic(TOPIC).subscriptionName("role").subscribe()) {
                assertEquals(tenantRole, tenant.topics().getStats(TOPIC).getSubscriptions().get("role").getConsumers().get(0).getAppId());
            }
            // allowed and refused requests, over the binary protocol and the admin API, all name the client in the log
            tenant.topics().getList(NAMESPACE);
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.topics().getList(OTHER_NAMESPACE));
            assertThrows(PulsarClientException.AuthorizationException.class, () -> client.newProducer(Schema.STRING).topic(OTHER_TOPIC).create());
        }

        String logs = pulsar.getLogs();
        assertTrue(logs, logs.contains(tenantRole));
        assertFalse(logs, logs.contains(tenantToken));
    }

    @Test
    public void revokedTokenIsRejectedAtAuthentication() throws Exception {
        try (PulsarAdmin revoked = admin(revokedToken)) {
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> revoked.clusters().getCluster("standalone"));
        }
        try (PulsarClient client = client(revokedToken)) {
            assertThrows(PulsarClientException.AuthenticationException.class, () -> client.newProducer(Schema.STRING).topic(TOPIC).create());
        }
    }
}
