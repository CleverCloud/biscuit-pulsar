package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.AuthenticationDataForwarded;
import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.authentication.AuthenticationDataSubscription;
import org.apache.pulsar.broker.resources.PulsarResources;
import org.apache.pulsar.common.naming.TopicName;
import org.apache.pulsar.common.policies.data.TopicOperation;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.Before;
import org.junit.Test;

import java.util.List;
import java.util.Set;

import static com.clevercloud.biscuitpulsar.BiscuitTestSupport.*;
import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.*;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The token authorization works with: where it is read from in the authentication data, the forwarded data of a
 * proxied request included, and the validation it goes through.
 */
public class AuthorizationTokenTest {
    private static final TopicName TOPIC_IN_SCOPE = TopicName.get(TOPIC_PATH);
    private static final TopicName TOPIC_ELSEWHERE = TopicName.get(TENANT + "/elsewhere/" + TOPIC);

    private final BiscuitTestSupport support = BiscuitTestSupport.withRoot(ROOT_KEY);
    private Biscuit root;
    private String rootRole;
    private String rootToken;
    private Biscuit client;
    private String clientRole;
    private String clientToken;
    private AuthorizationProviderBiscuit provider;

    @Before
    public void setUp() throws Exception {
        root = support.adminBiscuit();
        rootRole = support.authed(root);
        rootToken = root.serialize_b64url();
        client = support.attenuate(root, "check if " + topicVariableFact(TENANT, NAMESPACE));
        clientRole = support.authed(client);
        clientToken = client.serialize_b64url();
        provider = authorization(false);
    }

    /** A provider with {@code biscuitAcceptLegacyRole} as given, and a run limit no loaded machine reaches: these tests are not about it. */
    private AuthorizationProviderBiscuit authorization(boolean acceptLegacyRole) throws Exception {
        ServiceConfiguration conf = support.conf();
        conf.getProperties().setProperty(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "5000");
        conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_ACCEPT_LEGACY_ROLE, String.valueOf(acceptLegacyRole));
        AuthorizationProviderBiscuit authorization = new AuthorizationProviderBiscuit();
        authorization.initialize(conf, mock(PulsarResources.class));
        return authorization;
    }

    private static AuthenticationDataSource forwarded(AuthenticationDataSource requestData) {
        return AuthenticationDataForwarded.ofProxiedRequest(requestData);
    }

    private static AuthenticationDataSource subscribed(AuthenticationDataSource data) {
        return new AuthenticationDataSubscription(data, "sub");
    }

    private static boolean consume(AuthorizationProviderBiscuit provider, TopicName topic, String role, AuthenticationDataSource data) throws Exception {
        return provider.allowTopicOperationAsync(topic, role, TopicOperation.CONSUME, data).get();
    }

    private boolean consume(TopicName topic, String role, AuthenticationDataSource data) throws Exception {
        return consume(provider, topic, role, data);
    }

    private boolean superUser(String role, AuthenticationDataSource data) throws Exception {
        return provider.isSuperUser(role, data, provider.conf).get();
    }

    @Test
    public void tokenOfForwardedDataIsUsedWithItsChecks() throws Exception {
        AuthenticationDataSource data = forwarded(httpData(clientToken));

        assertTrue(consume(TOPIC_IN_SCOPE, clientRole, data));
        assertFalse(consume(TOPIC_ELSEWHERE, clientRole, data));
        assertFalse(superUser(clientRole, data));
        assertTrue(superUser(rootRole, forwarded(httpData(rootToken))));
    }

    @Test
    public void tokenOfForwardedDataInASubscriptionIsUsedWithItsChecks() throws Exception {
        for (AuthenticationDataSource data : List.of(
                subscribed(forwarded(httpData(clientToken))),
                // the request data already had the subscription
                subscribed(forwarded(subscribed(httpData(clientToken)))))) {
            assertTrue(consume(TOPIC_IN_SCOPE, clientRole, data));
            assertFalse(consume(TOPIC_ELSEWHERE, clientRole, data));
            assertFalse(superUser(clientRole, data));
        }

        // the subscription of the outer layer is the one the token's checks see
        Biscuit oneSubscription = support.attenuate(client, topicOperationCheck(TOPIC_IN_SCOPE, TopicOperation.CONSUME, "sub"));
        String role = support.authed(oneSubscription);
        AuthenticationDataSource request = forwarded(httpData(oneSubscription.serialize_b64url()));
        assertTrue(consume(TOPIC_IN_SCOPE, role, subscribed(request)));
        assertFalse(consume(TOPIC_IN_SCOPE, role, new AuthenticationDataSubscription(request, "other")));
    }

    @Test
    public void forwardedDataWithoutATokenIsRefused() throws Exception {
        assertTrue(superUser(rootRole, forwarded(httpData(rootToken))));
        AuthenticationDataSource empty = new AuthenticationDataSource() { };
        for (AuthenticationDataSource data : List.of(AuthenticationDataForwarded.INSTANCE, forwarded(empty), forwarded(subscribed(null)))) {
            for (AuthenticationDataSource layered : List.of(data, subscribed(data))) {
                assertFalse(superUser(rootRole, layered));
                assertFalse(consume(TOPIC_IN_SCOPE, clientRole, layered));
            }
        }
    }

    @Test
    public void forwardedDataWithTheTokenOfAnotherRoleIsRefused() throws Exception {
        // a proxy with its own token, and the role of its client
        String proxyToken = support.adminBiscuit().serialize_b64url();
        assertTrue(consume(TOPIC_IN_SCOPE, clientRole, forwarded(httpData(clientToken))));
        for (String other : List.of(proxyToken, rootToken)) {
            assertFalse(consume(TOPIC_IN_SCOPE, clientRole, forwarded(httpData(other))));
            assertFalse(consume(TOPIC_IN_SCOPE, clientRole, subscribed(forwarded(httpData(other)))));
        }
        assertFalse(superUser(rootRole, forwarded(httpData(proxyToken))));
        assertFalse(superUser(rootRole, forwarded(httpData(clientToken))));
    }

    @Test
    public void forwardedDataThatCannotBeReadIsRefused() throws Exception {
        assertTrue(superUser(rootRole, forwarded(httpData(rootToken))));
        AuthenticationDataForwarded unreadable = mock(AuthenticationDataForwarded.class);
        when(unreadable.getProxiedRequestData()).thenThrow(new IllegalStateException("unreadable"));

        assertFalse(superUser(rootRole, unreadable));
        assertFalse(consume(TOPIC_IN_SCOPE, clientRole, subscribed(unreadable)));
    }

    @Test
    public void legacyRoleWithForwardedDataFollowsTheSetting() throws Exception {
        String legacyRole = "biscuit:" + clientToken;
        AuthorizationProviderBiscuit accepting = authorization(true);
        for (AuthenticationDataSource data : List.of(forwarded(httpData(clientToken)), subscribed(forwarded(httpData(clientToken))))) {
            assertFalse(consume(provider, TOPIC_IN_SCOPE, legacyRole, data));
            assertTrue(consume(accepting, TOPIC_IN_SCOPE, legacyRole, data));
            assertFalse(consume(accepting, TOPIC_ELSEWHERE, legacyRole, data));
            // the role that names the token does not depend on the setting
            assertTrue(consume(accepting, TOPIC_IN_SCOPE, clientRole, data));
        }
        // HTTP request data only, and only with the token of the role
        assertFalse(consume(accepting, TOPIC_IN_SCOPE, legacyRole, forwarded(commandData(clientToken))));
        assertFalse(consume(accepting, TOPIC_IN_SCOPE, legacyRole, forwarded(httpData(rootToken))));
    }

    @Test
    public void revocationListAppliesAtAuthorization() throws Exception {
        String role = AuthenticationProviderBiscuit.role(Biscuit.from_b64url(REVOKED_TOKEN, support.root.public_key()));
        List<AuthenticationDataSource> requests = List.of(
                commandData(REVOKED_TOKEN), httpData(REVOKED_TOKEN), subscribed(commandData(REVOKED_TOKEN)),
                forwarded(httpData(REVOKED_TOKEN)), subscribed(forwarded(httpData(REVOKED_TOKEN))));
        for (AuthenticationDataSource data : requests) {
            assertFalse(superUser(role, data));
            assertFalse(consume(TOPIC_IN_SCOPE, role, data));
        }
        assertFalse(authorization(true).isSuperUser("biscuit:" + REVOKED_TOKEN, forwarded(httpData(REVOKED_TOKEN)), provider.conf).get());

        // the same requests pass with an empty list: nothing else refuses them
        Set<String> loaded = AuthenticationProviderBiscuit.revokedIdentifiers;
        assertEquals(2, loaded.size());
        AuthenticationProviderBiscuit.revokedIdentifiers = Set.of();
        try {
            for (AuthenticationDataSource data : requests) {
                assertTrue(superUser(role, data));
            }
        } finally {
            AuthenticationProviderBiscuit.revokedIdentifiers = loaded;
        }
    }

    @Test
    public void authorizationNeedsTheRevocationList() throws Exception {
        assertTrue(superUser(rootRole, httpData(rootToken)));
        Set<String> loaded = AuthenticationProviderBiscuit.revokedIdentifiers;
        AuthenticationProviderBiscuit.revokedIdentifiers = null;
        try {
            assertFalse(superUser(rootRole, httpData(rootToken)));
            assertFalse(superUser(rootRole, commandData(rootToken)));
        } finally {
            AuthenticationProviderBiscuit.revokedIdentifiers = loaded;
        }
        // initializing the authentication provider loads it
        support.authenticationProvider();
        assertEquals(loaded, AuthenticationProviderBiscuit.revokedIdentifiers);
        assertTrue(superUser(rootRole, httpData(rootToken)));
    }
}
