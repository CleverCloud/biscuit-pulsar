package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.client.admin.PulsarAdmin;
import org.apache.pulsar.client.admin.PulsarAdminException;
import org.apache.pulsar.client.api.Authentication;
import org.apache.pulsar.client.api.AuthenticationFactory;
import org.apache.pulsar.client.api.Consumer;
import org.apache.pulsar.client.api.Message;
import org.apache.pulsar.client.api.MessageId;
import org.apache.pulsar.client.api.Producer;
import org.apache.pulsar.client.api.PulsarClient;
import org.apache.pulsar.client.api.PulsarClientException;
import org.apache.pulsar.client.api.Schema;
import org.apache.pulsar.common.policies.data.TenantInfo;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.PulsarContainer;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.lifecycle.Startables;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static com.clevercloud.biscuitpulsar.PulsarBrokerIT.brokerConf;
import static com.clevercloud.biscuitpulsar.PulsarBrokerIT.role;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.namespaceFact;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.topicVariableFact;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Clients that reach the broker through a real Pulsar proxy ({@code bin/pulsar proxy}) of the image under test, for
 * the two ways a proxy identifies itself to the broker:
 * <ul>
 * <li>{@link #tokenProxy} has a biscuit of its own. It sends it on binary connections only: the broker authenticates
 * a forwarded admin request with the token of the client.</li>
 * <li>{@link #certificateProxy} has a TLS client certificate. The broker authenticates a forwarded admin request with
 * that certificate, as the role of the proxy; the client is the one {@code X-Original-Principal} names, and its token
 * is in the {@code Authorization} header.</li>
 * </ul>
 * {@link #legacyProxy} is identified like {@link #tokenProxy}, but runs the last 4.0.x release of the plugin, as a
 * proxy not yet upgraded does during a rolling upgrade. It announces its binary clients as {@code biscuit:<token>}; the
 * broker authenticates the forwarded token again ({@code authenticateOriginalAuthData}) and names them with its own role.
 * One broker serves all three. {@code AuthenticationProviderTls} comes first in its providers: Pulsar tries them in order
 * on a request that does not name its authentication method, which is the case of those of {@link AuthenticationBiscuit}.
 */
public class ProxyIT {
    private static final Logger log = LoggerFactory.getLogger(ProxyIT.class);

    private static final String TENANT = "tenantIT";
    private static final String NAMESPACE = TENANT + "/ns";
    private static final String OTHER_NAMESPACE = TENANT + "/other";
    private static final String OTHER_TOPIC = "persistent://" + OTHER_NAMESPACE + "/topic";

    private static final String BROKER_HOST = "broker";
    /** The common name of the certificate of {@link #certificateProxy}, hence its role. */
    private static final String CERTIFICATE_ROLE = "certificate-proxy";
    private static final String TLS_DIRECTORY = "/pulsar/tls/";
    private static final String KEYSTORE_PASSWORD = "changeit";

    @ClassRule
    public static final TemporaryFolder certificates = new TemporaryFolder();

    private static final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();
    private static final Network network = Network.newNetwork();
    private static PulsarContainer broker;
    private static GenericContainer<?> tokenProxy;
    private static GenericContainer<?> certificateProxy;
    private static GenericContainer<?> legacyProxy;
    private static String adminToken;
    private static String tenantToken;

    @BeforeClass
    public static void startBrokerAndProxies() throws Exception {
        Biscuit root = support.adminBiscuit();
        adminToken = root.serialize_b64url();
        tenantToken = support.attenuate(root, "check if " + namespaceFact(TENANT, "ns") + " or " + topicVariableFact(TENANT, "ns")).serialize_b64url();
        String proxyToken = support.adminBiscuit().serialize_b64url();

        KeyPem brokerKey = selfSigned(BROKER_HOST);
        KeyPem proxyKey = selfSigned(CERTIFICATE_ROLE);
        String trusted = brokerKey.certificate + proxyKey.certificate;

        broker = PulsarBrokerIT.broker(support, adminToken, "")
                .withEnv("PULSAR_MEM", "-Xms512m -Xmx512m -XX:MaxDirectMemorySize=512m")
                .withEnv(brokerConf("advertisedAddress"), BROKER_HOST)
                .withEnv(brokerConf("authenticationProviders"), "org.apache.pulsar.broker.authentication.AuthenticationProviderTls," + AuthenticationProviderBiscuit.class.getName())
                .withEnv(brokerConf("authenticateOriginalAuthData"), "true")
                .withEnv(brokerConf("proxyRoles"), role(support, proxyToken) + "," + CERTIFICATE_ROLE)
                // Pulsar authorizes the proxy as well as its client; this role is not a biscuit's
                .withEnv(brokerConf("superUserRoles"), CERTIFICATE_ROLE)
                .withEnv(brokerConf(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME), "10000")
                .withEnv(brokerConf("brokerServicePortTls"), "6651")
                .withEnv(brokerConf("webServicePortTls"), "8443")
                .withEnv(brokerConf("tlsCertificateFilePath"), TLS_DIRECTORY + "cert.pem")
                .withEnv(brokerConf("tlsKeyFilePath"), TLS_DIRECTORY + "key.pem")
                .withEnv(brokerConf("tlsTrustCertsFilePath"), TLS_DIRECTORY + "trusted.pem");
        broker.withNetwork(network).withNetworkAliases(BROKER_HOST);
        withTlsFiles(broker, brokerKey, trusted);

        tokenProxy = proxy("token-proxy", PulsarBrokerIT.brokerLibJars())
                .withEnv(brokerConf("brokerServiceURL"), "pulsar://" + BROKER_HOST + ":6650")
                .withEnv(brokerConf("brokerWebServiceURL"), "http://" + BROKER_HOST + ":8080")
                .withEnv(brokerConf("brokerClientAuthenticationPlugin"), "org.apache.pulsar.client.impl.auth.AuthenticationToken")
                .withEnv(brokerConf("brokerClientAuthenticationParameters"), "token:" + proxyToken);

        certificateProxy = proxy("certificate-proxy", PulsarBrokerIT.brokerLibJars())
                .withEnv(brokerConf("tlsEnabledWithBroker"), "true")
                // not used with TLS, see proxy.conf
                .withEnv(brokerConf("proxyZeroCopyModeEnabled"), "false")
                .withEnv(brokerConf("brokerServiceURLTLS"), "pulsar+ssl://" + BROKER_HOST + ":6651")
                .withEnv(brokerConf("brokerWebServiceURLTLS"), "https://" + BROKER_HOST + ":8443")
                .withEnv(brokerConf("brokerClientTrustCertsFilePath"), TLS_DIRECTORY + "trusted.pem")
                .withEnv(brokerConf("brokerClientAuthenticationPlugin"), "org.apache.pulsar.client.impl.auth.AuthenticationTls")
                .withEnv(brokerConf("brokerClientAuthenticationParameters"), "tlsCertFile:" + TLS_DIRECTORY + "cert.pem,tlsKeyFile:" + TLS_DIRECTORY + "key.pem");
        withTlsFiles(certificateProxy, proxyKey, trusted);

        legacyProxy = proxy("legacy-proxy", legacyLibJars())
                .withEnv(brokerConf("brokerServiceURL"), "pulsar://" + BROKER_HOST + ":6650")
                .withEnv(brokerConf("brokerWebServiceURL"), "http://" + BROKER_HOST + ":8080")
                .withEnv(brokerConf("brokerClientAuthenticationPlugin"), "org.apache.pulsar.client.impl.auth.AuthenticationToken")
                .withEnv(brokerConf("brokerClientAuthenticationParameters"), "token:" + proxyToken);

        Startables.deepStart(broker, tokenProxy, certificateProxy, legacyProxy).join();

        try (PulsarAdmin admin = PulsarAdmin.builder().serviceHttpUrl(broker.getHttpServiceUrl()).authentication(new AuthenticationBiscuit(adminToken)).build()) {
            admin.tenants().createTenant(TENANT, TenantInfo.builder().allowedClusters(Set.of("standalone")).build());
            admin.namespaces().createNamespace(NAMESPACE);
            admin.namespaces().createNamespace(OTHER_NAMESPACE);
            admin.topics().createNonPartitionedTopic(OTHER_TOPIC);
        }
    }

    @AfterClass
    public static void stopBrokerAndProxies() {
        for (GenericContainer<?> container : new GenericContainer<?>[]{legacyProxy, certificateProxy, tokenProxy, broker}) {
            if (container != null) {
                container.stop();
            }
        }
        network.close();
    }

    /** The jars of the last 4.0.x release: its plugin jar, and the same libraries as the plugin under test. */
    private static List<Path> legacyLibJars() throws Exception {
        Path jar = Path.of(System.getProperty("biscuitPulsar.jar"));
        List<Path> jars = new ArrayList<>(PulsarBrokerIT.brokerLibJars());
        jars.remove(jar);
        jars.add(Path.of(System.getProperty("biscuitPulsar.legacyJar")));
        return jars;
    }

    /**
     * A proxy of the image under test, not started yet, with the plugin {@code jars}, that authenticates its clients
     * with biscuits and forwards their credentials. It has no authorization provider: with one, Pulsar requires a metadata store reachable by the
     * proxy, which a standalone broker does not offer. The broker authorizes.
     */
    private static GenericContainer<?> proxy(String name, List<Path> jars) {
        GenericContainer<?> proxy = new GenericContainer<>(DockerImageName.parse(broker.getDockerImageName()))
                .withNetwork(network)
                .withExposedPorts(PulsarContainer.BROKER_PORT, PulsarContainer.BROKER_HTTP_PORT)
                .withCommand("/bin/bash", "-c", "bin/apply-config-from-env.py conf/proxy.conf && exec bin/pulsar proxy")
                .withEnv("PULSAR_MEM", "-Xms128m -Xmx128m -XX:MaxDirectMemorySize=256m")
                .withEnv(brokerConf("clusterName"), "standalone")
                .withEnv(brokerConf("authenticationEnabled"), "true")
                .withEnv(brokerConf("authenticationProviders"), AuthenticationProviderBiscuit.class.getName())
                .withEnv(brokerConf(AuthenticationProviderBiscuit.CONF_BISCUIT_PUBLIC_ROOT_KEY), support.publicKeyHex())
                .withEnv(brokerConf("forwardAuthorizationCredentials"), "true")
                .withCopyToContainer(Transferable.of(""), "/etc/biscuit/revocation_list.hex.conf")
                .withLogConsumer(new Slf4jLogConsumer(log).withPrefix(name))
                // the proxy's own page: the proxy starts its binary port before its web server
                .waitingFor(Wait.forHttp("/metrics").forPort(PulsarContainer.BROKER_HTTP_PORT)
                        .withHeader("Authorization", "Bearer " + adminToken)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        for (Path jar : jars) {
            proxy.withCopyFileToContainer(MountableFile.forHostPath(jar), "/pulsar/lib/" + jar.getFileName());
        }
        return proxy;
    }

    /** A self-signed certificate and its private key, in PEM. */
    private record KeyPem(String certificate, String key) {
    }

    /** Generates a key and its certificate for {@code commonName} with the {@code keytool} of the running JDK. */
    private static KeyPem selfSigned(String commonName) throws Exception {
        Path store = certificates.getRoot().toPath().resolve(commonName + ".p12");
        Path output = certificates.newFile().toPath();
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", commonName, "-dname", "CN=" + commonName, "-keyalg", "RSA", "-keysize", "2048", "-validity", "2",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", KEYSTORE_PASSWORD)
                .redirectErrorStream(true).redirectOutput(output.toFile()).start();
        assertEquals(Files.readString(output), 0, keytool.waitFor());

        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, KEYSTORE_PASSWORD.toCharArray());
        }
        return new KeyPem(pem("CERTIFICATE", keys.getCertificate(commonName).getEncoded()),
                pem("PRIVATE KEY", keys.getKey(commonName, KEYSTORE_PASSWORD.toCharArray()).getEncoded()));
    }

    private static String pem(String type, byte[] der) {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        return "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n";
    }

    private static void withTlsFiles(GenericContainer<?> container, KeyPem own, String trusted) {
        container.withCopyToContainer(Transferable.of(own.certificate), TLS_DIRECTORY + "cert.pem")
                .withCopyToContainer(Transferable.of(own.key), TLS_DIRECTORY + "key.pem")
                .withCopyToContainer(Transferable.of(trusted), TLS_DIRECTORY + "trusted.pem");
    }

    private static PulsarAdmin admin(GenericContainer<?> proxy, Authentication authentication) throws PulsarClientException {
        return PulsarAdmin.builder()
                .serviceHttpUrl("http://" + proxy.getHost() + ":" + proxy.getMappedPort(PulsarContainer.BROKER_HTTP_PORT))
                .authentication(authentication).build();
    }

    private static PulsarClient client(GenericContainer<?> proxy, String token) throws PulsarClientException {
        return PulsarClient.builder()
                .serviceUrl("pulsar://" + proxy.getHost() + ":" + proxy.getMappedPort(PulsarContainer.BROKER_PORT))
                .authentication(new AuthenticationBiscuit(token)).build();
    }

    private static String topic(String name) {
        return "persistent://" + NAMESPACE + "/" + name;
    }

    // The proxy has a biscuit

    @Test
    public void behindTokenProxyTenantProducesAndConsumesInItsNamespaceOnly() throws Exception {
        assertProducesAndConsumesInItsNamespaceOnly(tokenProxy, topic("messages-token-proxy"));
    }

    @Test
    public void behindTokenProxyTenantAdministersItsNamespace() throws Exception {
        String topic = topic("created-behind-token-proxy");
        assertAdministersItsNamespace(tokenProxy, new AuthenticationBiscuit(tenantToken), topic);
        assertCreatedAs(role(support, tenantToken), topic);
    }

    @Test
    public void behindTokenProxyTenantIsRefusedOutsideItsNamespace() throws Exception {
        assertRefusedOutsideItsNamespace(tokenProxy);
    }

    @Test
    public void behindTokenProxyAdminTokenIsSuperUser() throws Exception {
        assertSuperUser(tokenProxy);
    }

    // The proxy has a client certificate

    @Test
    public void behindCertificateProxyTenantProducesAndConsumesInItsNamespaceOnly() throws Exception {
        assertProducesAndConsumesInItsNamespaceOnly(certificateProxy, topic("messages-certificate-proxy"));
    }

    @Test
    public void behindCertificateProxyTenantAdministersItsNamespace() throws Exception {
        String topic = topic("created-behind-certificate-proxy");
        assertAdministersItsNamespace(certificateProxy, new AuthenticationBiscuit(tenantToken), topic);
        assertCreatedAs(CERTIFICATE_ROLE, topic);
    }

    /** Pulsar's own token client names its authentication method: the broker then authenticates the token, not the certificate. */
    @Test
    public void behindCertificateProxyTenantWithThePulsarTokenClientAdministersItsNamespace() throws Exception {
        String topic = topic("created-behind-certificate-proxy-by-token-client");
        assertAdministersItsNamespace(certificateProxy, AuthenticationFactory.token(tenantToken), topic);
        assertCreatedAs(role(support, tenantToken), topic);
    }

    @Test
    public void behindCertificateProxyTenantIsRefusedOutsideItsNamespace() throws Exception {
        assertRefusedOutsideItsNamespace(certificateProxy);
    }

    @Test
    public void behindCertificateProxyAdminTokenIsSuperUser() throws Exception {
        assertSuperUser(certificateProxy);
    }

    // The proxy runs 4.0.x: a rolling upgrade, broker first

    @Test
    public void behindLegacyProxyTenantProducesAndConsumesInItsNamespaceOnly() throws Exception {
        assertProducesAndConsumesInItsNamespaceOnly(legacyProxy, topic("messages-legacy-proxy"));
    }

    /**
     * The legacy proxy announces {@code biscuit:<token>}; the broker authenticates the forwarded token again and names
     * the client with the role it computes, which is what its log of the producer shows ({@code role: …} up to 4.x,
     * {@code principal=…} on 5.x). (Topic stats would not tell:
     * Pulsar names a consumer by the role of the connection, the proxy's, and does not expose a producer's.)
     */
    @Test
    public void behindLegacyProxyBrokerNamesTheClientWithoutItsToken() throws Exception {
        String topic = topic("role-legacy-proxy");
        try (PulsarClient client = client(legacyProxy, tenantToken);
             Producer<String> producer = client.newProducer(Schema.STRING).topic(topic).create()) {
            producer.send("hello");
        }
        String tenantRole = role(support, tenantToken);
        String logs = broker.getLogs();
        List<String> creations = logs.lines().filter(line -> line.contains("Created new producer") && line.contains(topic)).toList();
        assertTrue(creations.toString(), creations.stream().anyMatch(line -> line.contains(tenantRole)));
        assertFalse("the broker logs the tenant's token", logs.contains(tenantToken));
    }

    private static void assertProducesAndConsumesInItsNamespaceOnly(GenericContainer<?> proxy, String topic) throws Exception {
        try (PulsarClient client = client(proxy, tenantToken)) {
            try (Consumer<String> consumer = client.newConsumer(Schema.STRING).topic(topic).subscriptionName("it").subscribe();
                 Producer<String> producer = client.newProducer(Schema.STRING).topic(topic).create()) {
                producer.send("hello");
                Message<String> message = consumer.receive(30, TimeUnit.SECONDS);
                assertEquals("hello", message.getValue());
                consumer.acknowledge(message);
            }
            assertThrows(PulsarClientException.AuthorizationException.class, () -> client.newProducer(Schema.STRING).topic(OTHER_TOPIC).create());
            assertThrows(PulsarClientException.AuthorizationException.class, () -> client.newConsumer(Schema.STRING).topic(OTHER_TOPIC).subscriptionName("it").subscribe());
        }
    }

    private static void assertAdministersItsNamespace(GenericContainer<?> proxy, Authentication tenantAuthentication, String topic) throws Exception {
        try (PulsarAdmin tenant = admin(proxy, tenantAuthentication)) {
            tenant.topics().createNonPartitionedTopic(topic);
            assertTrue(tenant.topics().getList(NAMESPACE).contains(topic));
            tenant.topics().createSubscription(topic, "it", MessageId.earliest);
            assertEquals(List.of("it"), tenant.topics().getSubscriptions(topic));
        }
    }

    private static void assertRefusedOutsideItsNamespace(GenericContainer<?> proxy) throws Exception {
        try (PulsarAdmin tenant = admin(proxy, new AuthenticationBiscuit(tenantToken))) {
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.topics().getList(OTHER_NAMESPACE));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.topics().createNonPartitionedTopic(OTHER_TOPIC + "-created-by-tenant"));
            assertThrows(PulsarAdminException.NotAuthorizedException.class, () -> tenant.clusters().getCluster("standalone"));
        }
    }

    private static void assertSuperUser(GenericContainer<?> proxy) throws Exception {
        try (PulsarAdmin admin = admin(proxy, new AuthenticationBiscuit(adminToken))) {
            admin.clusters().getCluster("standalone");
            assertTrue(admin.tenants().getTenants().contains(TENANT));
        }
    }

    /** The broker logs the creation of a topic with the role it authenticated the request as. */
    private static void assertCreatedAs(String role, String topic) {
        List<String> creations = broker.getLogs().lines().filter(line -> line.contains("Successfully created") && line.contains(topic)).toList();
        assertTrue(creations.toString(), creations.stream().anyMatch(line -> line.contains(role)));
    }
}
