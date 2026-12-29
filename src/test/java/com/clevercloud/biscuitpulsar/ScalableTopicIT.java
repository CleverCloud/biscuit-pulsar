package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.client.admin.PulsarAdmin;
import org.apache.pulsar.common.naming.TopicName;
import org.apache.pulsar.common.policies.data.TenantInfo;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.AfterClass;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.PulsarContainer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Locale;
import java.util.Set;

import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.topicFact;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

/**
 * Migration of a regular topic to a scalable one (PIP-475, Pulsar 5.0 and later) with a biscuit scoped to that
 * topic: the token may migrate it, not another topic, and keeps producing and consuming on the scalable topic
 * through the V5 client. Skipped on the 4.x images, which have neither the operation nor the V5 client.
 *
 * <p>The admin client of the compile target (4.x) has no scalable-topic API, so the migration is a plain REST call;
 * the V5 client is the {@code pulsar-client} CLI of the broker image, which picks it for {@code topic://} names.
 */
public class ScalableTopicIT {
    private static final String TENANT = "scalableIT";
    private static final String NAMESPACE = TENANT + "/ns";
    private static final String MIGRATED = "migrated";
    private static final String OTHER = "other";

    private static final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();
    private static PulsarContainer pulsar;
    /** Scoped to {@link #MIGRATED}, in either domain: the topic fact carries no domain. */
    private static String topicToken;
    /** {@link #topicToken} with the check UPGRADING.md gives to withhold the migration. */
    private static String noMigrationToken;

    @BeforeClass
    public static void startBroker() throws Exception {
        String image = System.getProperty("pulsar.image", "apachepulsar/pulsar:4.0.4");
        Assume.assumeTrue("scalable topics need Pulsar 5 or later, not " + image, majorVersion(image) >= 5);

        Biscuit root = support.adminBiscuit();
        String adminToken = root.serialize_b64url();
        Biscuit topic = support.attenuate(root, "check if " + topicFact(TopicName.get("persistent://" + NAMESPACE + "/" + MIGRATED)));
        topicToken = topic.serialize_b64url();
        noMigrationToken = support.attenuate(topic, "check if topic_operation($op), $op != \"migrate_to_scalable\" or namespace_operation($op)").serialize_b64url();

        pulsar = PulsarBrokerIT.broker(support, adminToken, "");
        pulsar.start();

        try (PulsarAdmin admin = PulsarAdmin.builder().serviceHttpUrl(pulsar.getHttpServiceUrl()).authentication(new AuthenticationBiscuit(adminToken)).build()) {
            admin.tenants().createTenant(TENANT, TenantInfo.builder().allowedClusters(Set.of("standalone")).build());
            admin.namespaces().createNamespace(NAMESPACE);
            admin.topics().createNonPartitionedTopic("persistent://" + NAMESPACE + "/" + MIGRATED);
            admin.topics().createNonPartitionedTopic("persistent://" + NAMESPACE + "/" + OTHER);
        }
    }

    @AfterClass
    public static void stopBroker() {
        if (pulsar != null) {
            pulsar.stop();
        }
    }

    /**
     * The major version of a {@code [registry[:port]/]repository[:tag]} image, or {@link Integer#MAX_VALUE} for a tag
     * that is not a version, such as a missing tag ({@code latest}).
     */
    static int majorVersion(String image) {
        String name = image.substring(image.lastIndexOf('/') + 1);
        int colon = name.lastIndexOf(':');
        if (colon < 0) {
            return Integer.MAX_VALUE;
        }
        String tag = name.substring(colon + 1);
        try {
            return Integer.parseInt(tag.split("[.-]")[0]);
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }

    private static int migrate(String topic, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(pulsar.getHttpServiceUrl() + "/admin/v2/scalable/" + NAMESPACE + "/" + topic + "/migrate"))
                .header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        try (HttpClient http = HttpClient.newHttpClient()) {
            return http.send(request, HttpResponse.BodyHandlers.ofString()).statusCode();
        }
    }

    /**
     * Runs the broker image's {@code pulsar-client} as {@code token}, against the broker in the same container, for at
     * most 60 seconds: a consumer waiting for a message that never comes fails the test rather than hanging it.
     */
    private static Container.ExecResult cli(String token, String... command) throws Exception {
        String[] prefix = {"timeout", "60", "bin/pulsar-client", "--url", "pulsar://localhost:" + PulsarContainer.BROKER_PORT,
                "--auth-plugin", "org.apache.pulsar.client.impl.auth.AuthenticationToken", "--auth-params=token:" + token};
        String[] args = new String[prefix.length + command.length];
        System.arraycopy(prefix, 0, args, 0, prefix.length);
        System.arraycopy(command, 0, args, prefix.length, command.length);
        return pulsar.execInContainer(args);
    }

    /** The broker refuses an admin request for authorization with 401 or 403, depending on its version and the endpoint. */
    private static void assertRefused(String reason, int status) {
        assertTrue(reason + ": got " + status, status == 401 || status == 403);
    }

    @Test
    public void topicTokenMigratesItsTopicAndKeepsUsingIt() throws Exception {
        assertRefused("a token scoped to another topic may not migrate this one", migrate(OTHER, topicToken));
        assertRefused("the check of UPGRADING.md withholds the migration", migrate(MIGRATED, noMigrationToken));

        assertEquals(204, migrate(MIGRATED, topicToken));

        String scalable = "topic://" + NAMESPACE + "/" + MIGRATED;
        Container.ExecResult produced = cli(topicToken, "produce", scalable, "-m", "after-migration");
        assertEquals(produced.getStdout() + produced.getStderr(), 0, produced.getExitCode());

        Container.ExecResult consumed = cli(topicToken, "consume", scalable, "-s", "it", "-p", "Earliest", "-n", "1");
        assertEquals(consumed.getStdout() + consumed.getStderr(), 0, consumed.getExitCode());
        assertTrue(consumed.getStdout() + consumed.getStderr(), consumed.getStdout().contains("after-migration"));
    }

    /** {@link #OTHER} exists, as a regular topic the V5 client reads through its synthetic layout: the refusal is the authorization's. */
    @Test
    public void topicTokenCannotUseAnotherTopicThroughTheV5Client() throws Exception {
        Container.ExecResult produced = cli(topicToken, "produce", "topic://" + NAMESPACE + "/" + OTHER, "-m", "refused");
        String output = produced.getStdout() + produced.getStderr();
        assertNotEquals(output, 0, produced.getExitCode());
        assertNotEquals("refused by the timeout, not by the broker: " + output, 124, produced.getExitCode());
        assertTrue(output, output.toLowerCase(Locale.ROOT).contains("not authorized") || output.contains("AuthorizationException"));
    }
}
