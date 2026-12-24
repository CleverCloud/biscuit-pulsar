package com.clevercloud.biscuitpulsar;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.jsonwebtoken.Jwts;
import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.resources.PulsarResources;
import org.apache.pulsar.common.naming.TopicName;
import org.apache.pulsar.common.policies.data.TopicOperation;
import org.biscuitsec.biscuit.token.Biscuit;
import org.junit.Test;
import org.slf4j.LoggerFactory;

import javax.crypto.SecretKey;
import java.util.Base64;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * The edges of {@code biscuitAcceptLegacyRole} and {@code biscuitAnnounceLegacyRole}: what the two settings must
 * leave alone. Each test fails when the guard it names is removed from a provider.
 */
public class LegacyRoleSettingsTest {
    /** Accept alone, announce alone, both. */
    private static final boolean[][] SETTINGS = {{true, false}, {false, true}, {true, true}};

    private final BiscuitTestSupport support = BiscuitTestSupport.randomRoot();

    private static AuthenticationDataSource data(boolean http, boolean command, String commandToken, String bearer, String originalPrincipal) {
        return new AuthenticationDataSource() {
            @Override
            public boolean hasDataFromHttp() {
                return http;
            }

            @Override
            public boolean hasDataFromCommand() {
                return command;
            }

            @Override
            public String getCommandData() {
                return commandToken;
            }

            @Override
            public String getHttpHeader(String name) {
                return switch (name) {
                    case "Authorization" -> bearer == null ? null : "Bearer " + bearer;
                    case "X-Original-Principal" -> originalPrincipal;
                    default -> null;
                };
            }
        };
    }

    /** HTTP data of a request that carries {@code bearer} and announces {@code originalPrincipal}. */
    private static AuthenticationDataSource http(String bearer, String originalPrincipal) {
        return data(true, false, null, bearer, originalPrincipal);
    }

    /** A configuration with the two settings as given, and a run limit no loaded machine reaches: these tests are not about it. */
    private ServiceConfiguration conf(boolean accept, boolean announce) {
        ServiceConfiguration conf = support.conf();
        conf.getProperties().setProperty(AuthorizationProviderBiscuit.CONF_BISCUIT_RUNLIMITS_MAX_TIME, "5000");
        conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_ACCEPT_LEGACY_ROLE, String.valueOf(accept));
        conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE, String.valueOf(announce));
        return conf;
    }

    private static AuthenticationProviderBiscuit authentication(ServiceConfiguration conf) throws Exception {
        AuthenticationProviderBiscuit provider = new AuthenticationProviderBiscuit();
        provider.initialize(conf);
        return provider;
    }

    private static AuthorizationProviderBiscuit authorization(ServiceConfiguration conf) throws Exception {
        AuthorizationProviderBiscuit provider = new AuthorizationProviderBiscuit();
        provider.initialize(conf, mock(PulsarResources.class));
        return provider;
    }

    /** With {@code biscuitSupportJWT}, a JWT client keeps the role of its JWT, whatever is announced: the settings rename biscuits only. */
    @Test
    public void jwtClientKeepsItsRole() throws Exception {
        SecretKey key = Jwts.SIG.HS256.key().build();
        String jwt = Jwts.builder().subject("alice").signWith(key).compact();
        for (boolean[] setting : SETTINGS) {
            ServiceConfiguration conf = conf(setting[0], setting[1]);
            conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_SUPPORT_JWT, "true");
            conf.getProperties().setProperty("tokenSecretKey", "data:;base64," + Base64.getEncoder().encodeToString(key.getEncoded()));
            AuthenticationProviderBiscuit provider = authentication(conf);
            assertEquals("alice", provider.authenticate(http(jwt, null)));
            assertEquals("alice", provider.authenticate(http(jwt, "biscuit:" + jwt)));
            assertEquals("alice", provider.authenticate(http(jwt, "alice")));
        }
    }

    /** Only the exact legacy role of the bearer, as the request spells it, is kept. */
    @Test
    public void nearMissOfTheLegacyRoleIsNotKept() throws Exception {
        String token = support.adminBiscuit().serialize_b64url();
        String role = authentication(conf(false, false)).authenticate(BiscuitTestSupport.commandData(token));
        AuthenticationProviderBiscuit accepting = authentication(conf(true, false));
        assertEquals("biscuit:" + token, accepting.authenticate(http(token, "biscuit:" + token)));
        assertEquals(role, accepting.authenticate(http(token, "biscuit:" + token + "x")));
        assertEquals(role, accepting.authenticate(http(token, "biscuit:" + token + "=")));
        assertEquals(role, accepting.authenticate(http(token, "biscuit:" + token.substring(0, token.length() - 1))));
        assertEquals(role, accepting.authenticate(http(token, "BISCUIT:" + token)));
    }

    /** Data that says both HTTP and command is not an HTTP request: no legacy role is given, and none is accepted. */
    @Test
    public void dataFromHttpAndCommandIsNotAnHttpRequest() throws Exception {
        Biscuit root = support.adminBiscuit();
        String token = root.serialize_b64url();
        String role = support.authed(root);
        String legacy = "biscuit:" + token;
        for (boolean[] setting : SETTINGS) {
            ServiceConfiguration conf = conf(setting[0], setting[1]);
            assertEquals(role, authentication(conf).authenticate(data(true, true, token, token, legacy)));
            assertEquals(role, authentication(conf).authenticate(data(true, true, token, token, null)));
            assertFalse(authorization(conf).isSuperUser(legacy, data(true, true, token, token, legacy), conf).get());
            assertTrue(authorization(conf).isSuperUser(role, data(true, true, token, token, legacy), conf).get());
        }
    }

    /**
     * The legacy role with data that carries no token is refused.
     */
    @Test
    public void legacyRoleWithDataThatCarriesNoTokenIsRefused() throws Exception {
        Biscuit root = support.adminBiscuit();
        String token = root.serialize_b64url();
        support.authed(root);
        String legacy = "biscuit:" + token;
        TopicName topic = TopicName.get(BiscuitTestSupport.NS + "/test");
        List<AuthenticationDataSource> tokenless = List.of(new AuthenticationDataSource() { }, http(null, legacy));
        for (boolean[] setting : SETTINGS) {
            ServiceConfiguration conf = conf(setting[0], setting[1]);
            AuthorizationProviderBiscuit rolling = authorization(conf);
            assertTrue(rolling.isSuperUser(legacy, BiscuitTestSupport.httpData(token), conf).get());
            for (AuthenticationDataSource data : tokenless) {
                assertFalse(rolling.isSuperUser(legacy, data, conf).get());
                assertFalse(rolling.allowTopicOperationAsync(topic, legacy, TopicOperation.PRODUCE, data).get());
            }
        }
    }

    /** A refused legacy role is logged in its short form. */
    @Test
    public void refusedLegacyRoleIsLoggedInShortForm() throws Exception {
        Biscuit root = support.adminBiscuit();
        String token = root.serialize_b64url();
        support.authed(root);
        TopicName topic = TopicName.get(BiscuitTestSupport.NS + "/test");
        Logger logger = (Logger) LoggerFactory.getLogger(AuthorizationProviderBiscuit.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        Level before = logger.getLevel();
        logger.setLevel(Level.WARN);
        logger.addAppender(appender);
        try {
            ServiceConfiguration conf = conf(false, false);
            assertFalse(authorization(conf).allowTopicOperationAsync(topic, "biscuit:" + token, TopicOperation.PRODUCE, new AuthenticationDataSource() { }).get());
            assertFalse(authorization(conf).allowTopicOperationAsync(topic, "biscuit:" + token, TopicOperation.PRODUCE, BiscuitTestSupport.httpData(token)).get());
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(before);
        }
        assertTrue(appender.list.stream().anyMatch(event -> event.getFormattedMessage().contains("does not carry the biscuit of role")));
        assertTrue(appender.list.stream().anyMatch(event -> event.getFormattedMessage().contains("<not a revocation id, " + token.length() + " characters>")));
    }
}
