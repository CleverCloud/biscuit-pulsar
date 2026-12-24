package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.client.admin.PulsarAdmin;
import org.apache.pulsar.common.policies.data.TenantInfo;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.testcontainers.containers.PulsarContainer;

import java.util.Set;

import static com.clevercloud.biscuitpulsar.PulsarBrokerIT.role;
import static com.clevercloud.biscuitpulsar.PulsarBrokerIT.servedBehindAProxy;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.namespaceFact;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.topicVariableFact;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * The broker side of a rolling upgrade from 4.0.x, on a real broker of the image under test: with
 * {@code biscuitAcceptLegacyRole=true}, admin requests forwarded by a proxy that still announces its clients as
 * {@code biscuit:<token>} are served. The requests are sent as a Pulsar proxy sends them, see
 * {@link PulsarBrokerIT#servedBehindAProxy}; {@link PulsarBrokerIT} shows the same requests refused by default.
 */
public class LegacyRoleIT {
    private static final String TENANT = "legacyIT";
    private static final String TOPICS = "/admin/v2/persistent/" + TENANT + "/ns";
    private static final String OTHER_TOPICS = "/admin/v2/persistent/" + TENANT + "/other";
    /** Super-user only. */
    private static final String CLUSTER = "/admin/v2/clusters/standalone";

    private static final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();
    private static PulsarContainer pulsar;
    private static String adminToken;
    private static String tenantToken;

    @BeforeClass
    public static void startBroker() throws Exception {
        Biscuit root = support.adminBiscuit();
        adminToken = root.serialize_b64url();
        tenantToken = support.attenuate(root, "check if " + namespaceFact(TENANT, "ns") + " or " + topicVariableFact(TENANT, "ns")).serialize_b64url();

        pulsar = PulsarBrokerIT.broker(support, adminToken, "")
                .withEnv(PulsarBrokerIT.brokerConf(AuthenticationProviderBiscuit.CONF_BISCUIT_ACCEPT_LEGACY_ROLE), "true");
        pulsar.start();

        try (PulsarAdmin admin = PulsarAdmin.builder().serviceHttpUrl(pulsar.getHttpServiceUrl()).authentication(new AuthenticationBiscuit(adminToken)).build()) {
            admin.tenants().createTenant(TENANT, TenantInfo.builder().allowedClusters(Set.of("standalone")).build());
            admin.namespaces().createNamespace(TENANT + "/ns");
            admin.namespaces().createNamespace(TENANT + "/other");
        }
    }

    @AfterClass
    public static void stopBroker() {
        if (pulsar != null) {
            pulsar.stop();
        }
    }

    @Test
    public void settingIsReportedAtStartup() {
        assertTrue(pulsar.getLogs(), pulsar.getLogs().contains("biscuitAcceptLegacyRole=true: "));
    }

    @Test
    public void proxyOnEitherVersionIsServed() throws Exception {
        // a proxy on 4.0.x announces the token, a proxy on 4.1.0 the name of the token, a direct client nothing
        assertTrue(servedBehindAProxy(pulsar, CLUSTER, adminToken, "biscuit:" + adminToken));
        assertTrue(servedBehindAProxy(pulsar, CLUSTER, adminToken, role(support, adminToken)));
        assertTrue(servedBehindAProxy(pulsar, CLUSTER, adminToken, null));
    }

    /** Under the legacy role a token keeps its own rights and no other. */
    @Test
    public void legacyRoleGivesTheRightsOfTheTokenOfTheRequest() throws Exception {
        String legacyTenant = "biscuit:" + tenantToken;
        assertTrue(servedBehindAProxy(pulsar, TOPICS, tenantToken, legacyTenant));
        assertFalse(servedBehindAProxy(pulsar, OTHER_TOPICS, tenantToken, legacyTenant));
        assertFalse(servedBehindAProxy(pulsar, CLUSTER, tenantToken, legacyTenant));
        // announcing another token, by its legacy role or by its name, does not change the rights
        assertFalse(servedBehindAProxy(pulsar, CLUSTER, tenantToken, "biscuit:" + adminToken));
        assertFalse(servedBehindAProxy(pulsar, CLUSTER, tenantToken, role(support, adminToken)));
        assertFalse(servedBehindAProxy(pulsar, OTHER_TOPICS, tenantToken, "biscuit:" + adminToken));
        // the header is not ignored either: on a request the token alone would be allowed, Pulsar refuses the mismatch
        assertTrue(servedBehindAProxy(pulsar, TOPICS, tenantToken, null));
        assertFalse(servedBehindAProxy(pulsar, TOPICS, tenantToken, "biscuit:" + adminToken));
    }
}
