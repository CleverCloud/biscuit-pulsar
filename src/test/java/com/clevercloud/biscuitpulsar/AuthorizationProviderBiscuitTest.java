package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authorization.PulsarAuthorizationProvider;
import org.apache.pulsar.broker.resources.PulsarResources;
import org.apache.pulsar.client.admin.GrantTopicPermissionOptions;
import org.apache.pulsar.client.admin.RevokeTopicPermissionOptions;
import org.apache.pulsar.common.naming.NamespaceName;
import org.apache.pulsar.common.naming.TopicName;
import org.apache.pulsar.common.policies.data.AuthAction;
import org.apache.pulsar.common.policies.data.BrokerOperation;
import org.apache.pulsar.common.policies.data.ClusterOperation;
import org.apache.pulsar.common.policies.data.NamespaceOperation;
import org.apache.pulsar.common.policies.data.PolicyName;
import org.apache.pulsar.common.policies.data.PolicyOperation;
import org.apache.pulsar.common.policies.data.TopicOperation;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;

import static com.clevercloud.biscuitpulsar.BiscuitTestSupport.*;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.*;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.junit.Assert.assertTrue;

public class AuthorizationProviderBiscuitTest {
    private final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();
    private final AuthorizationProviderBiscuit provider = new AuthorizationProviderBiscuit();

    /** These tests are not about the run limit: one that a loaded machine does not reach. */
    @Before
    public void initializeProvider() throws Exception {
        ServiceConfiguration conf = support.conf();
        conf.getProperties().setProperty(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "5000");
        provider.initialize(conf, mock(PulsarResources.class));
    }

    /** The usual tenant scope: one namespace and every topic in it. */
    private String namespaceScope() {
        return "check if " + namespaceFact(TENANT, NAMESPACE) + " or " + topicVariableFact(TENANT, NAMESPACE);
    }

    private boolean topicOp(String role, String topic, TopicOperation operation) throws Exception {
        return topicOp(role, topic, operation, authData(role));
    }

    private boolean topicOp(String role, String topic, TopicOperation operation, AuthenticationDataSource authData) throws Exception {
        return provider.allowTopicOperationAsync(TopicName.get(topic), role, operation, authData).get();
    }

    private boolean namespaceOp(String role, String namespace, NamespaceOperation operation) throws Exception {
        return provider.allowNamespaceOperationAsync(NamespaceName.get(namespace), role, operation, authData(role)).get();
    }

    private boolean namespacePolicy(String role, String namespace, PolicyName policy, PolicyOperation operation) throws Exception {
        return provider.allowNamespacePolicyOperationAsync(NamespaceName.get(namespace), policy, operation, role, authData(role)).get();
    }

    private boolean topicPolicy(String role, String topic, PolicyName policy, PolicyOperation operation) throws Exception {
        return provider.allowTopicPolicyOperationAsync(TopicName.get(topic), role, policy, operation, authData(role)).get();
    }

    @Test
    public void testAccessOnlyToValidData() throws Exception {
        String role = support.authed(support.adminBiscuit(topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.PRODUCE)));

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + TOPIC, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/" + TOPIC, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, NS + "/topicForbidden", TopicOperation.PRODUCE));
    }

    /** A tenant may read back the replicated-subscription status it may set, in its namespace only. */
    @Test
    public void testTenantReadsAndSetsReplicatedSubscriptionStatus() throws Exception {
        String role = support.authed(support.adminBiscuit(namespaceScope()));

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.GET_REPLICATED_SUBSCRIPTION_STATUS));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.SET_REPLICATED_SUBSCRIPTION_STATUS));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + TOPIC, TopicOperation.GET_REPLICATED_SUBSCRIPTION_STATUS));
    }

    /** Topic properties: a tenant reads and removes them, but may not write them (see BiscuitTopicOperation). */
    @Test
    public void testTenantRemovesButDoesNotWriteTopicProperties() throws Exception {
        String role = support.authed(support.adminBiscuit(namespaceScope()));

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.GET_METADATA));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.DELETE_METADATA));
        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.UPDATE_METADATA));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + TOPIC, TopicOperation.DELETE_METADATA));
    }

    /** Trimming only drops what retention no longer keeps: a tenant may trim its topics, not another namespace's. */
    @Test
    public void testTenantTrimsItsTopics() throws Exception {
        String role = support.authed(support.adminBiscuit(namespaceScope()));

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.TRIM_TOPIC));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + TOPIC, TopicOperation.TRIM_TOPIC));
    }

    /**
     * A token of its own root with these checks, authenticated. Each token of {@link #testReadmeExamples} has its
     * own fixture: built from one shared symbol table, a second token with the same new names would not carry
     * them, and its checks would never hold (see {@link BiscuitTestSupport#attenuate}).
     */
    private static String readmeToken(String... checks) throws Exception {
        BiscuitTestSupport own = BiscuitTestSupport.randomRoot();
        return own.authed(own.adminBiscuit(checks));
    }

    /** The attenuations the README gives, as written there (with this test's tenant, namespace and topic). */
    @Test
    public void testReadmeExamples() throws Exception {
        String topic = "\"" + TENANT + "\", \"" + NAMESPACE + "\", \"" + TOPIC + "\"";

        String producer = readmeToken("check if topic(" + topic + "), topic_operation(\"produce\")");
        assertTrue(topicOp(producer, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(topicOp(producer, TOPIC_PATH, TopicOperation.LOOKUP));
        assertFalse(topicOp(producer, TOPIC_PATH, TopicOperation.CONSUME));
        assertFalse(topicOp(producer, NS + "/other", TopicOperation.PRODUCE));

        // a lookup names no subscription: a check that requires one refuses it, so the client cannot connect
        String subscriptionOnly = readmeToken("check if topic(" + topic + "), topic_operation(\"consume\"), subscription(\"billing\")");
        assertTrue(topicOp(subscriptionOnly, TOPIC_PATH, TopicOperation.CONSUME, subscription(subscriptionOnly, "billing")));
        assertFalse(topicOp(subscriptionOnly, TOPIC_PATH, TopicOperation.LOOKUP));

        String consumer = readmeToken("check if topic(" + topic + "), topic_operation(\"lookup\") or topic(" + topic + "), topic_operation(\"consume\"), subscription(\"billing\")");
        assertTrue(topicOp(consumer, TOPIC_PATH, TopicOperation.LOOKUP));
        assertTrue(topicOp(consumer, TOPIC_PATH, TopicOperation.CONSUME, subscription(consumer, "billing")));
        assertFalse(topicOp(consumer, TOPIC_PATH, TopicOperation.CONSUME, subscription(consumer, "other")));
        assertFalse(topicOp(consumer, TOPIC_PATH, TopicOperation.PRODUCE));

        String expired = readmeToken("check if namespace(\"" + TENANT + "\", \"" + NAMESPACE + "\") or topic(\"" + TENANT + "\", \"" + NAMESPACE + "\", $topic)", "check if time($time), $time <= 2020-01-01T00:00:00Z");
        assertFalse(topicOp(expired, TOPIC_PATH, TopicOperation.PRODUCE));
        String valid = readmeToken("check if namespace(\"" + TENANT + "\", \"" + NAMESPACE + "\") or topic(\"" + TENANT + "\", \"" + NAMESPACE + "\", $topic)", "check if time($time), $time <= 2100-01-01T00:00:00Z");
        assertTrue(topicOp(valid, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(namespaceOp(valid, NS, NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(valid, TENANT + "/other", NamespaceOperation.CREATE_TOPIC));
    }

    @Test
    public void testProduceAndNotConsumeOnTopic() throws Exception {
        String role = support.authed(support.adminBiscuit(topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.PRODUCE)));

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME));
    }

    @Test
    public void testProduceAndConsumeOnDifferentNamespacesTopics() throws Exception {
        String ns1Topic = TENANT + "/ns1/" + TOPIC;
        String ns2Topic = TENANT + "/ns2/" + TOPIC;
        String ns1Consume = topicOperation(TopicName.get(ns1Topic), TopicOperation.CONSUME);
        String ns2Produce = topicOperation(TopicName.get(ns2Topic), TopicOperation.PRODUCE);
        String role = support.authed(support.adminBiscuit(String.format("check if %s or %s", ns1Consume, ns2Produce)));

        assertTrue(topicOp(role, ns1Topic, TopicOperation.CONSUME));
        assertTrue(topicOp(role, ns2Topic, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, ns1Topic, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, ns2Topic, TopicOperation.CONSUME));
    }

    @Test
    public void testProduceAndNotConsumeAttenuatedOnTopic() throws Exception {
        Biscuit rootBiscuit = support.adminBiscuit();
        String admin = support.authed(rootBiscuit);
        assertTrue(topicOp(admin, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(topicOp(admin, TOPIC_PATH, TopicOperation.CONSUME));

        String role = support.authed(support.attenuate(rootBiscuit, topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.PRODUCE)));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME));
    }

    @Test
    public void testConsumeAndNotProduceOnTopic() throws Exception {
        String role = support.authed(support.adminBiscuit(topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.CONSUME)));

        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME));
    }

    @Test
    public void testConsumerAndNotProduceAttenuatedOnTopic() throws Exception {
        Biscuit rootBiscuit = support.adminBiscuit();
        String admin = support.authed(rootBiscuit);
        assertTrue(topicOp(admin, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(topicOp(admin, TOPIC_PATH, TopicOperation.CONSUME));

        String role = support.authed(support.attenuate(rootBiscuit, topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.CONSUME)));
        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME));
    }

    @Test
    public void testTopicCreation() throws Exception {
        // biscuit allowing the "create topic" operation anywhere
        Biscuit rootBiscuit = support.adminBiscuit("check if namespace_operation(\"create_topic\")");
        String role = support.authed(rootBiscuit);
        assertTrue(namespaceOp(role, NS, NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(role, NS, NamespaceOperation.DELETE_TOPIC));
        assertTrue(namespaceOp(role, TENANT + "/namespace123", NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(role, TENANT + "/namespace123", NamespaceOperation.DELETE_TOPIC));
        assertTrue(namespaceOp(role, "tenant123/" + NAMESPACE, NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(role, "tenant123/" + NAMESPACE, NamespaceOperation.DELETE_TOPIC));

        // attenuate it to a single tenant/namespace
        String attenuated = support.authed(support.attenuate(rootBiscuit, "check if " + namespaceFact(TENANT, NAMESPACE)));
        assertTrue(namespaceOp(attenuated, NS, NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(attenuated, NS, NamespaceOperation.DELETE_TOPIC));
        assertFalse(namespaceOp(attenuated, TENANT + "/namespace123", NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(attenuated, TENANT + "/namespace123", NamespaceOperation.DELETE_TOPIC));
        assertFalse(namespaceOp(attenuated, "tenant123/" + NAMESPACE, NamespaceOperation.CREATE_TOPIC));
        assertFalse(namespaceOp(attenuated, "tenant123/" + NAMESPACE, NamespaceOperation.DELETE_TOPIC));
    }

    @Test
    public void testReadWriteTopicInNamespace() throws Exception {
        String role = support.authed(support.adminBiscuit("check if " + topicVariableFact(NamespaceName.get(NS)) + ", topic_operation($operation), [\"produce\",\"consume\"].contains($operation)"));

        assertTrue(topicOp(role, NS + "/test", TopicOperation.CONSUME));
        assertTrue(topicOp(role, NS + "/test123", TopicOperation.CONSUME));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/test123", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, TENANT + "/namespace123/test123", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenant123/" + NAMESPACE + "/test123", TopicOperation.PRODUCE));

        // any other operation requires more rights
        assertFalse(namespaceOp(role, NS, NamespaceOperation.DELETE_TOPIC));
    }

    @Test
    public void testTopicOperation() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), "check if " + topicVariableFact(TENANT, NAMESPACE) + ", topic_operation($4)"));

        assertTrue(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.CONSUME));

        // any other operation requires more rights
        assertFalse(namespaceOp(role, NS, NamespaceOperation.DELETE_TOPIC));
    }

    @Test
    public void testLimitations() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), namespaceScope()));

        assertTrue(namespacePolicy(role, NS, PolicyName.COMPACTION, PolicyOperation.WRITE));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.CREATE_TOPIC));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.GET_TOPIC));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.GET_TOPICS));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.DELETE_TOPIC));
        assertFalse(namespaceOp(role, TENANT + "/random-ns", NamespaceOperation.DELETE_TOPIC));
        assertFalse(namespaceOp(role, "random-tenant/" + NAMESPACE, NamespaceOperation.DELETE_TOPIC));
        assertFalse(namespaceOp(role, NS, NamespaceOperation.ADD_BUNDLE));
        assertFalse(namespaceOp(role, NS, NamespaceOperation.DELETE_BUNDLE));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.GET_BUNDLE));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.CLEAR_BACKLOG));
        assertTrue(namespaceOp(role, NS, NamespaceOperation.UNSUBSCRIBE));
        assertTrue(namespacePolicy(role, NS, PolicyName.ALL, PolicyOperation.READ));
        assertTrue(namespacePolicy(role, NS, PolicyName.TTL, PolicyOperation.READ));
        assertFalse(namespacePolicy(role, NS, PolicyName.OFFLOAD, PolicyOperation.WRITE));
        assertTrue(namespacePolicy(role, NS, PolicyName.SCHEMA_COMPATIBILITY_STRATEGY, PolicyOperation.WRITE));
        assertFalse(namespacePolicy(role, NS, PolicyName.REPLICATION, PolicyOperation.WRITE));
        assertTrue(namespacePolicy(role, NS, PolicyName.REPLICATION, PolicyOperation.READ));

        AuthenticationDataSource noSubscription = subscription(role, null);
        assertTrue(topicOp(role, NS + "/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, TENANT + "/random-ns/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, "random-tenant/random-ns/test", TopicOperation.CONSUME, noSubscription));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.CONSUME, noSubscription));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/test123", TopicOperation.CONSUME, noSubscription));
        assertTrue(topicOp(role, NS + "/test123", TopicOperation.PRODUCE));
        assertTrue(topicPolicy(role, NS + "/test", PolicyName.ALL, PolicyOperation.READ));
        assertFalse(topicPolicy(role, NS + "/test", PolicyName.ALL, PolicyOperation.WRITE));

        assertFalse(provider.isSuperUser(role, authData(role), support.conf()).get());
    }

    @Test
    public void testClusterAndBrokerOperationsAreSuperUserOnly() throws Exception {
        Biscuit rootBiscuit = support.adminBiscuit();
        String admin = support.authed(rootBiscuit);
        String tenant = support.authed(support.attenuate(rootBiscuit, namespaceScope()));

        assertTrue(provider.allowClusterOperationAsync("cluster", ClusterOperation.GET_CLUSTER, admin, authData(admin)).get());
        assertTrue(provider.allowClusterPolicyOperationAsync("cluster", admin, PolicyName.NAMESPACE_ISOLATION, PolicyOperation.WRITE, authData(admin)).get());
        assertTrue(provider.allowBrokerOperationAsync("cluster", "broker-1", BrokerOperation.LIST_OWNED_NAMESPACES, admin, authData(admin)).get());

        assertFalse(provider.allowClusterOperationAsync("cluster", ClusterOperation.GET_CLUSTER, tenant, authData(tenant)).get());
        assertFalse(provider.allowClusterPolicyOperationAsync("cluster", tenant, PolicyName.NAMESPACE_ISOLATION, PolicyOperation.READ, authData(tenant)).get());
        assertFalse(provider.allowBrokerOperationAsync("cluster", "broker-1", BrokerOperation.LIST_OWNED_NAMESPACES, tenant, authData(tenant)).get());
    }

    @Test
    public void testPulsar4PolicyNamesStayReadOnlyForTenants() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), namespaceScope()));

        // policy names added by Pulsar 4.x: readable, never writable by an attenuated token
        for (PolicyName policy : new PolicyName[]{PolicyName.DISPATCHER_PAUSE_ON_ACK_STATE_PERSISTENT, PolicyName.ALLOW_CLUSTERS, PolicyName.ALLOW_CUSTOM_METRIC_LABELS, PolicyName.CLUSTER_MIGRATION, PolicyName.NAMESPACE_ISOLATION}) {
            assertTrue(policy.name(), namespacePolicy(role, NS, policy, PolicyOperation.READ));
            assertTrue(policy.name(), topicPolicy(role, NS + "/test", policy, PolicyOperation.READ));
            assertFalse(policy.name(), namespacePolicy(role, NS, policy, PolicyOperation.WRITE));
            assertFalse(policy.name(), topicPolicy(role, NS + "/test", policy, PolicyOperation.WRITE));
        }
    }

    private PulsarAuthorizationProvider mockDefaultProvider() throws Exception {
        PulsarAuthorizationProvider defaultProvider = mock(PulsarAuthorizationProvider.class);
        Field field = AuthorizationProviderBiscuit.class.getDeclaredField("defaultProvider");
        field.setAccessible(true);
        field.set(provider, defaultProvider);
        return defaultProvider;
    }

    @Test
    public void testNonBiscuitRolesDelegateToDefaultProvider() throws Exception {
        PulsarAuthorizationProvider defaultProvider = mockDefaultProvider();

        // a non-biscuit role (e.g. JWT) reaches the default provider on the 4.x hooks and on isSuperUser
        String jwtRole = "jwt-user";
        when(defaultProvider.allowClusterOperationAsync("cluster", ClusterOperation.GET_CLUSTER, jwtRole, null)).thenReturn(CompletableFuture.completedFuture(true));
        when(defaultProvider.allowClusterPolicyOperationAsync("cluster", jwtRole, PolicyName.NAMESPACE_ISOLATION, PolicyOperation.READ, null)).thenReturn(CompletableFuture.completedFuture(true));
        when(defaultProvider.allowBrokerOperationAsync("cluster", "broker-1", BrokerOperation.LIST_BROKERS, jwtRole, null)).thenReturn(CompletableFuture.completedFuture(true));
        when(defaultProvider.isSuperUser(jwtRole, null, null)).thenReturn(CompletableFuture.completedFuture(false));
        assertTrue(provider.allowClusterOperationAsync("cluster", ClusterOperation.GET_CLUSTER, jwtRole, null).get());
        assertTrue(provider.allowClusterPolicyOperationAsync("cluster", jwtRole, PolicyName.NAMESPACE_ISOLATION, PolicyOperation.READ, null).get());
        assertTrue(provider.allowBrokerOperationAsync("cluster", "broker-1", BrokerOperation.LIST_BROKERS, jwtRole, null).get());
        assertFalse(provider.isSuperUser(jwtRole, null, null).get());
    }

    /** The default provider of Pulsar 5, which has {@code copyPermissionsAsync}; the compile target's does not. */
    public static class CopyingDefaultProvider extends PulsarAuthorizationProvider {
        TopicName copiedFrom;
        TopicName copiedTo;

        public CompletableFuture<Void> copyPermissionsAsync(TopicName sourceTopicName, TopicName targetTopicName) {
            copiedFrom = sourceTopicName;
            copiedTo = targetTopicName;
            return CompletableFuture.completedFuture(null);
        }
    }

    @Test
    public void testMigrationCopiesTheGrantsOfNonBiscuitRolesThroughTheDefaultProvider() throws Exception {
        CopyingDefaultProvider defaultProvider = new CopyingDefaultProvider();
        Field field = AuthorizationProviderBiscuit.class.getDeclaredField("defaultProvider");
        field.setAccessible(true);
        field.set(provider, defaultProvider);
        TopicName regular = TopicName.get("persistent://" + NS + "/migrated");
        // topic:// (the scalable domain) is unknown to the compile target: any second name shows the forwarding
        TopicName scalable = TopicName.get("persistent://" + NS + "/migrated-target");

        provider.copyPermissionsAsync(regular, scalable).get();

        assertEquals(regular, defaultProvider.copiedFrom);
        assertEquals(scalable, defaultProvider.copiedTo);
    }

    @Test
    public void testCopyOfPermissionsIsANoOpWhenTheDefaultProviderHasNone() throws Exception {
        mockDefaultProvider();
        assertNull(provider.copyPermissionsAsync(TopicName.get("persistent://" + NS + "/a"), TopicName.get("persistent://" + NS + "/b")).get());
    }

    private static void assertRefused(CompletableFuture<?> future) {
        ExecutionException refused = assertThrows(ExecutionException.class, future::get);
        assertEquals(AuthorizationProviderBiscuit.PERMISSION_MANAGEMENT_DISABLED, refused.getCause().getMessage());
    }

    @Test
    public void testPulsarPermissionManagementIsRefusedAndNeverStored() throws Exception {
        PulsarAuthorizationProvider defaultProvider = mockDefaultProvider();
        String role = "someone";
        NamespaceName ns = NamespaceName.get(NS);
        TopicName topic = TopicName.get(NS + "/test");

        // every write is refused, whatever the caller, and never reaches Pulsar's permission store
        assertRefused(provider.grantPermissionAsync(ns, Set.of(AuthAction.produce), role, null));
        assertRefused(provider.grantPermissionAsync(topic, Set.of(AuthAction.produce), role, null));
        assertRefused(provider.grantPermissionAsync(List.<GrantTopicPermissionOptions>of()));
        assertRefused(provider.grantSubscriptionPermissionAsync(ns, "sub", Set.of(role), null));
        assertRefused(provider.revokePermissionAsync(ns, role));
        assertRefused(provider.revokePermissionAsync(topic, role));
        assertRefused(provider.revokePermissionAsync(List.<RevokeTopicPermissionOptions>of()));
        assertRefused(provider.revokeSubscriptionPermissionAsync(ns, "sub", role, null));
        // topic deletion has nothing to clean up
        assertNull(provider.removePermissionsAsync(topic).get());
        verifyNoInteractions(defaultProvider);

        // reads stay truthful, so a leftover ACL remains visible
        CompletableFuture<Map<String, Set<AuthAction>>> nsPermissions = CompletableFuture.completedFuture(Map.of("legacy", Set.of(AuthAction.consume)));
        CompletableFuture<Map<String, Set<AuthAction>>> topicPermissions = CompletableFuture.completedFuture(Map.of());
        CompletableFuture<Map<String, Set<String>>> subscriptionPermissions = CompletableFuture.completedFuture(Map.of());
        when(defaultProvider.getPermissionsAsync(ns)).thenReturn(nsPermissions);
        when(defaultProvider.getPermissionsAsync(topic)).thenReturn(topicPermissions);
        when(defaultProvider.getSubscriptionPermissionsAsync(ns)).thenReturn(subscriptionPermissions);
        assertSame(nsPermissions, provider.getPermissionsAsync(ns));
        assertSame(topicPermissions, provider.getPermissionsAsync(topic));
        assertSame(subscriptionPermissions, provider.getSubscriptionPermissionsAsync(ns));
    }

    private static ServiceConfiguration confWith(String... keyValues) {
        Properties properties = new Properties();
        for (int i = 0; i < keyValues.length; i += 2) {
            properties.setProperty(keyValues[i], keyValues[i + 1]);
        }
        ServiceConfiguration conf = new ServiceConfiguration();
        conf.setProperties(properties);
        return conf;
    }

    @Test
    public void testRunLimitsAreReadFromConfWithDefaultsForAbsentOrBlankKeys() throws Exception {
        PulsarResources resources = mock(PulsarResources.class);
        AuthorizationProviderBiscuit fresh = new AuthorizationProviderBiscuit();

        fresh.initialize(confWith(
                AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_FACTS, "5000",
                AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_ITERATIONS, " 250 ",
                AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "30"), resources);
        assertEquals(5000, fresh.runLimits().maxFacts);
        assertEquals(250, fresh.runLimits().maxIterations);
        assertEquals(Duration.ofMillis(30), fresh.runLimits().maxTime);

        // a second initialize with blank (broker.conf "key=") and absent keys falls back to the defaults,
        // not to the values of the previous call
        fresh.initialize(confWith(
                AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_FACTS, "",
                AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "  "), resources);
        assertEquals(AuthorizationProviderBiscuit.DEFAULT_RUNLIMITS_MAX_FACTS, fresh.runLimits().maxFacts);
        assertEquals(AuthorizationProviderBiscuit.DEFAULT_RUNLIMITS_MAX_ITERATIONS, fresh.runLimits().maxIterations);
        assertEquals(Duration.ofMillis(AuthorizationProviderBiscuit.DEFAULT_RUNLIMITS_MAX_TIME_MILLIS), fresh.runLimits().maxTime);
    }

    @Test
    public void testSuperUser() throws Exception {
        String admin = support.authed(support.adminBiscuit());

        assertTrue(provider.isSuperUser(admin, authData(admin), support.conf()).get());
        assertTrue(namespacePolicy(admin, "randomTenant/randomNamespace", PolicyName.REPLICATION, PolicyOperation.WRITE));
    }

    @Test
    public void testNsLimitationsThenPrefixLimitation() throws Exception {
        String prefix = "INSTANCE_PREFIX_TO_DEFINE";
        // limit to the namespace, then to tenant/namespace/PREFIX*
        Biscuit biscuit = support.attenuate(support.adminBiscuit(), namespaceScope());
        biscuit = support.attenuate(biscuit, "check if " + topicVariableFact(TENANT, NAMESPACE) + ", $topic.starts_with(\"" + prefix + "\")");
        String role = support.authed(biscuit);

        assertFalse(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/" + prefix, TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/" + prefix + "-concat", TopicOperation.PRODUCE));
    }

    @Test
    public void testLimitProduceOnTopicStartsWith() throws Exception {
        String prefix = "PREFIX";
        // limit to produce on tenant/namespace/PREFIX*
        String role = support.authed(support.attenuate(support.adminBiscuit(), "check if " + topicVariableFact(TENANT, NAMESPACE) + "," + topicOperationFact(TopicOperation.PRODUCE) + ", $topic.starts_with(\"" + prefix + "\")"));

        assertFalse(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/" + prefix, TopicOperation.PRODUCE));
        assertTrue(topicOp(role, NS + "/" + prefix + "-concat", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, NS + "/test", TopicOperation.CONSUME));
        assertFalse(topicOp(role, NS + "/" + prefix, TopicOperation.CONSUME));
        assertFalse(topicOp(role, NS + "/" + prefix + "-concat", TopicOperation.CONSUME));
    }

    @Test
    public void testConsumeOverrideLookup() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), "check if " + topicVariableFact(TENANT, NAMESPACE) + "," + topicOperationFact(TopicOperation.CONSUME)));

        assertTrue(topicOp(role, NS + "/test", TopicOperation.LOOKUP));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.CONSUME));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/test", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/test", TopicOperation.PRODUCE));
    }

    @Test
    public void testProduceOverrideLookup() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), "check if " + topicVariableFact(TENANT, NAMESPACE) + "," + topicOperationFact(TopicOperation.PRODUCE)));

        assertTrue(topicOp(role, NS + "/test", TopicOperation.LOOKUP));
        assertTrue(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/test", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/test", TopicOperation.PRODUCE));
    }

    @Test
    public void testLookupIsNotOverrodeByProduceOrConsume() throws Exception {
        String role = support.authed(support.attenuate(support.adminBiscuit(), "check if " + topicVariableFact(TENANT, NAMESPACE) + "," + topicOperationFact(TopicOperation.LOOKUP)));

        assertLookupOnly(role);
    }

    @Test
    public void testLookupIsNotOverrodeByProduceOrConsumeWithBiscuitV3Compatibility() throws Exception {
        BiscuitTestSupport fixedRoot = BiscuitTestSupport.withRoot("005248AE3870664EFC914A287BD2DB70626316E2CD004FA138837E8430D9A5CF");

        // biscuit generated with biscuit-java v3.0.1 of the testLookupIsNotOverrodeByProduceOrConsume test
        Biscuit biscuit = Biscuit.from_b64url("EnYKDBgDIggKBggEEgIYDRIkCAASIOHcyKojONtsqsY1UjQQTQ3u3RT6b3lEYQ3qzBEemeaWGkDFlr56tGlo-Z1RloR1nScE13xMJWoOspcB5UP1FJ0Lt_0FCD4_3pccskLgDntQHAxc3ugF6Db8k4uUjs3EqJkLGs0BCmMKBXRvcGljCgp0ZW5hbnRUZXN0Cg1uYW1lc3BhY2VUZXN0Cg90b3BpY19vcGVyYXRpb24KBmxvb2t1cBgDMiQKIgoCCBsSEgiACBIDGIEIEgMYgggSAwiACBIICIMIEgMYhAgSJAgAEiAdRHtivWCRZ9IhUui2vkCFtCnCOQoGlgZ3QN1DAEc3BhpAI8SI62pQde-ZIjFX6qDV5rd-94_SRAk7EVGHmoY58ulf04dDX7jN4hIu28DE0Q0p3ebRxOwhuCCgabZl_NktBSIiCiAAUkiuOHBmTvyRSih70ttwYmMW4s0AT6E4g36EMNmlzw==", fixedRoot.root.public_key());
        String role = fixedRoot.authed(biscuit);

        assertLookupOnly(role);
    }

    private void assertLookupOnly(String role) throws Exception {
        assertTrue(topicOp(role, NS + "/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/test", TopicOperation.LOOKUP));
        assertFalse(topicOp(role, NS + "/test", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, NS + "/test", TopicOperation.CONSUME));
    }

    @Test
    public void testTokenIsReadFromAuthDataNotFromRole() throws Exception {
        Biscuit biscuit = support.attenuate(support.adminBiscuit(), namespaceScope());
        String token = biscuit.serialize_b64url();
        String role = support.authed(biscuit);
        TopicName topic = TopicName.get(NS + "/test");

        // binary protocol, HTTP, and the wrapper the broker adds for a subscription
        assertTrue(provider.allowTopicOperationAsync(topic, role, TopicOperation.PRODUCE, commandData(token)).get());
        assertTrue(provider.allowTopicOperationAsync(topic, role, TopicOperation.PRODUCE, httpData(token)).get());
        assertTrue(provider.allowTopicOperationAsync(topic, role, TopicOperation.CONSUME, subscription(role, "sub")).get());
    }

    @Test
    public void testRoleWithoutItsTokenIsRefused() throws Exception {
        Biscuit rootBiscuit = support.adminBiscuit();
        String admin = support.authed(rootBiscuit);
        String tenant = support.authed(support.attenuate(rootBiscuit, namespaceScope()));
        TopicName topic = TopicName.get(NS + "/test");

        // no auth data, or auth data without a token: a proxy that does not forward its client's credentials
        assertFalse(provider.isSuperUser(admin, null, support.conf()).get());
        assertFalse(provider.allowTopicOperationAsync(topic, admin, TopicOperation.PRODUCE, null).get());
        assertFalse(provider.allowTopicOperationAsync(topic, admin, TopicOperation.PRODUCE, new AuthenticationDataSource() {
        }).get());
        // nor with a 4.0.x role
        assertFalse(provider.isSuperUser("biscuit:" + rootBiscuit.serialize_b64url(), null, support.conf()).get());

        // auth data carrying another valid token: the tenant's role does not get the admin's rights, nor the reverse
        assertFalse(provider.isSuperUser(tenant, authData(admin), support.conf()).get());
        assertFalse(provider.allowTopicOperationAsync(topic, admin, TopicOperation.PRODUCE, authData(tenant)).get());
        assertFalse(provider.allowTopicOperationAsync(topic, tenant, TopicOperation.PRODUCE, commandData("not-a-biscuit")).get());
    }

    @Test
    public void testLegacyRoleIsAcceptedOnlyWhenConfiguredAndOnlyForItsOwnToken() throws Exception {
        Biscuit rootBiscuit = support.adminBiscuit();
        Biscuit tenantBiscuit = support.attenuate(rootBiscuit, namespaceScope());
        support.authed(tenantBiscuit);
        String rootToken = rootBiscuit.serialize_b64url();
        String tenantToken = tenantBiscuit.serialize_b64url();
        String legacyTenant = "biscuit:" + tenantToken;
        TopicName topic = TopicName.get(NS + "/test");
        TopicName elsewhere = TopicName.get(TENANT + "/elsewhere/test");

        // by default the role a 4.0.x proxy computed is refused
        assertFalse(provider.allowTopicOperationAsync(topic, legacyTenant, TopicOperation.PRODUCE, httpData(tenantToken)).get());

        for (String setting : List.of(AuthenticationProviderBiscuit.CONF_BISCUIT_ACCEPT_LEGACY_ROLE, AuthenticationProviderBiscuit.CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE)) {
            ServiceConfiguration conf = support.conf();
            conf.getProperties().setProperty(setting, "true");
            // not about the run limit: one that a loaded machine does not reach
            conf.getProperties().setProperty(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "5000");
            AuthorizationProviderBiscuit rolling = new AuthorizationProviderBiscuit();
            rolling.initialize(conf, mock(PulsarResources.class));

            // accepted with the token it names in the data, and bound by that token's checks
            assertTrue(rolling.allowTopicOperationAsync(topic, legacyTenant, TopicOperation.PRODUCE, httpData(tenantToken)).get());
            assertFalse(rolling.allowTopicOperationAsync(elsewhere, legacyTenant, TopicOperation.PRODUCE, httpData(tenantToken)).get());
            assertFalse(rolling.isSuperUser(legacyTenant, httpData(tenantToken), conf).get());
            assertTrue(rolling.isSuperUser("biscuit:" + rootToken, httpData(rootToken), conf).get());
            // never without the token, and never with another one
            assertFalse(rolling.isSuperUser("biscuit:" + rootToken, null, conf).get());
            assertFalse(rolling.isSuperUser("biscuit:" + rootToken, httpData(tenantToken), conf).get());
            assertFalse(rolling.allowTopicOperationAsync(topic, legacyTenant, TopicOperation.PRODUCE, httpData(rootToken)).get());
            // nor on a binary connection, where authentication never gives the legacy role
            assertFalse(rolling.isSuperUser("biscuit:" + rootToken, commandData(rootToken), conf).get());
            assertFalse(rolling.allowTopicOperationAsync(topic, legacyTenant, TopicOperation.PRODUCE, commandData(tenantToken)).get());
            assertTrue(rolling.allowTopicOperationAsync(topic, support.authed(tenantBiscuit), TopicOperation.PRODUCE, commandData(tenantToken)).get());
        }
    }

    /** Root → one namespace → consume on one topic of it. */
    private String consumeOnTopicOnly() throws Exception {
        Biscuit namespaceOnly = support.attenuate(support.adminBiscuit(), namespaceScope());
        return support.authed(support.attenuate(namespaceOnly, "check if " + topicFact(TopicName.get(TOPIC_PATH)) + "," + topicOperationFact(TopicOperation.CONSUME)));
    }

    @Test
    public void testAuthorizeConsumptionOnSpecifiedTopic() throws Exception {
        String role = consumeOnTopicOnly();

        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + TOPIC, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/topicForbidden", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/" + TOPIC, TopicOperation.PRODUCE));
    }

    @Test
    public void testAuthorizeConsumptionOnSpecifiedTopicPartioned() throws Exception {
        String role = consumeOnTopicOnly();

        String partitioned = TOPIC + "-partition-0";
        assertTrue(topicOp(role, NS + "/" + partitioned, TopicOperation.CONSUME));
        assertFalse(topicOp(role, TENANT + "/namespaceForbidden/" + partitioned, TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/topicForbidden-partition-0", TopicOperation.PRODUCE));
        assertFalse(topicOp(role, "tenantForbidden/" + NAMESPACE + "/" + partitioned, TopicOperation.PRODUCE));
    }

    @Test
    public void testConsumeOnTopicWithAuthorizedSubscription() throws Exception {
        String subscription = "subNameTest";
        String role = support.authed(support.adminBiscuit(topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.CONSUME, subscription)));

        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE, subscription(role, subscription)));
        assertTrue(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME, subscription(role, subscription)));
    }

    @Test
    public void testConsumeOnTopicWithUnauthorizedSubscription() throws Exception {
        String role = support.authed(support.adminBiscuit(topicOperationCheck(TopicName.get(TOPIC_PATH), TopicOperation.CONSUME, "subNameTest")));

        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.PRODUCE, subscription(role, "wrongSubscriptionName")));
        assertFalse(topicOp(role, TOPIC_PATH, TopicOperation.CONSUME, subscription(role, "wrongSubscriptionName")));
    }
}
