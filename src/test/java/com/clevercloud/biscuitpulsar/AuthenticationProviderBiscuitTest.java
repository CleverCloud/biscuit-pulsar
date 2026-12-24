package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.authentication.AuthenticationState;
import org.apache.pulsar.broker.web.AuthenticationFilter;
import org.biscuitsec.biscuit.crypto.KeyPair;
import org.biscuitsec.biscuit.token.Biscuit;
import org.biscuitsec.biscuit.token.RevocationIdentifier;
import org.biscuitsec.biscuit.token.builder.Block;
import org.hamcrest.core.StringStartsWith;
import org.junit.Test;

import javax.naming.AuthenticationException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static com.clevercloud.biscuitpulsar.BiscuitTestSupport.commandData;
import static org.biscuitsec.biscuit.token.builder.Utils.fact;
import static org.biscuitsec.biscuit.token.builder.Utils.s;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

public class AuthenticationProviderBiscuitTest {
    private static final String ROOT_KEY = "D283C7E436D89C544CC2B20C1028A7ADDC18FCED6386A6130465C17B996CD893";

    private final BiscuitTestSupport support = BiscuitTestSupport.withRoot(ROOT_KEY);

    /** A token signed by {@code signer} with the single right fact these tests were written with, seeded rng. */
    private Biscuit rightBiscuit(KeyPair signer) throws Exception {
        Block authority = new Block();
        authority.add_fact(fact("right", Arrays.asList(s("topic"), s("public"), s("default"), s("test"), s("produce"))));
        return Biscuit.make(new SecureRandom(new byte[]{0, 0, 0, 0}), signer, authority.build(support.symbols));
    }

    /** A request from 127.0.0.1 that keeps its attributes, as a servlet container does. */
    private static HttpServletRequest servletRequest() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        doReturn("127.0.0.1").when(request).getRemoteAddr();
        doReturn(0).when(request).getRemotePort();
        Map<String, Object> attributes = new HashMap<>();
        doAnswer(call -> attributes.put(call.getArgument(0), call.getArgument(1))).when(request).setAttribute(anyString(), any());
        doAnswer(call -> attributes.get(call.<String>getArgument(0))).when(request).getAttribute(anyString());
        return request;
    }

    /** A provider with {@code biscuitAcceptLegacyRole} and {@code biscuitAnnounceLegacyRole} set as given. */
    private AuthenticationProviderBiscuit provider(boolean acceptLegacyRole, boolean announceLegacyRole) throws Exception {
        ServiceConfiguration conf = support.conf();
        conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_ACCEPT_LEGACY_ROLE, String.valueOf(acceptLegacyRole));
        conf.getProperties().setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE, String.valueOf(announceLegacyRole));
        AuthenticationProviderBiscuit provider = new AuthenticationProviderBiscuit();
        provider.initialize(conf);
        return provider;
    }

    /** The role {@code provider} gives an HTTP request that carries {@code token} and, as a proxy sets it, that original principal. */
    private static String httpRole(AuthenticationProviderBiscuit provider, String token, String originalPrincipal) throws Exception {
        HttpServletRequest request = servletRequest();
        doReturn("Bearer " + token).when(request).getHeader("Authorization");
        doReturn(originalPrincipal).when(request).getHeader("X-Original-Principal");
        assertTrue(authenticateHttp(provider, request));
        return (String) request.getAttribute(AuthenticationFilter.AuthenticatedRoleAttributeName);
    }

    /** The servlet hook of Pulsar 4, which its authentication filter calls for every admin request. */
    @SuppressWarnings("deprecation")
    private static boolean authenticateHttp(AuthenticationProviderBiscuit provider, HttpServletRequest request) throws Exception {
        return provider.authenticateHttpRequest(request, mock(HttpServletResponse.class));
    }

    @Test
    public void testAuthSecretKeyPair() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();

        String subject = provider.authenticate(commandData(rightBiscuit(support.root).serialize_b64url()));
        assertThat(subject, new StringStartsWith("biscuit:"));

        provider.close();
    }

    @Test
    public void testRoleIsTheRevocationIdOfTheLastBlock() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();
        Biscuit root = support.adminBiscuit();
        Biscuit attenuated = support.attenuate(root, "check if topic(\"tenant\", \"namespace\", \"topic\")");

        String role = provider.authenticate(commandData(attenuated.serialize_b64url()));

        // biscuit:<revocation id of the last block, lowercase hex>, as `biscuit inspect` prints it
        List<RevocationIdentifier> ids = attenuated.revocation_identifiers();
        assertEquals("biscuit:" + ids.get(ids.size() - 1).toHex().toLowerCase(Locale.ROOT), role);
        // stable for a token, distinct from the token it attenuates
        assertEquals(role, provider.authenticate(commandData(attenuated.serialize_b64url())));
        assertNotEquals(role, provider.authenticate(commandData(root.serialize_b64url())));

        provider.close();
    }

    @Test
    public void testRevocation() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();

        // signed by the test root key; its revocation id is listed in
        // src/test/resources/revocation_list.hex.conf
        String revoked = "EnYKDBgDIggKBggEEgIYDRIkCAASIBIC5i4sjzVzUyroatK6hvN8fTRhsjXMw92O-NiROTw9GkCkM_ONsoseifWjIfjgoGdfjP_0aJJIlh9DocoJsTNLoGjbDHkl0rsC2x7iwSYyDA-sa6PHygDUZiiiBXNIyKEJIiIKIFdiZFCflTHBU33dreAhAMAVl-tUQD7K8t80GDYhYnSL";
        Biscuit.from_b64url(revoked, support.root.public_key());

        AuthenticationException refused = assertThrows(AuthenticationException.class, () -> provider.authenticate(commandData(revoked)));
        assertEquals("Biscuit has been revoked.", refused.getMessage());

        // over HTTP too, under any of the rolling-upgrade settings
        for (AuthenticationProviderBiscuit rolling : List.of(provider, provider(true, false), provider(false, true), provider(true, true))) {
            refused = assertThrows(AuthenticationException.class, () -> rolling.authenticate(httpData(revoked, "biscuit:" + revoked)));
            assertEquals("Biscuit has been revoked.", refused.getMessage());
            refused = assertThrows(AuthenticationException.class, () -> rolling.authenticate(httpData(revoked, null)));
            assertEquals("Biscuit has been revoked.", refused.getMessage());
        }

        provider.close();
    }

    @Test
    public void testLoggableRole() throws Exception {
        String token = support.adminBiscuit().serialize_b64url();
        String role = support.authenticationProvider().authenticate(commandData(token));

        assertEquals(role, AuthenticationProviderBiscuit.loggable(role));
        assertEquals("jwt-user", AuthenticationProviderBiscuit.loggable("jwt-user"));
        // a 4.0.x role is written in a short form
        String legacy = AuthenticationProviderBiscuit.loggable("biscuit:" + token);
        assertEquals("biscuit:<not a revocation id, " + token.length() + " characters>", legacy);
        // an id in upper case, or cut short, is not the role this plugin computes
        String id = role.substring("biscuit:".length());
        assertEquals("biscuit:<not a revocation id, 128 characters>", AuthenticationProviderBiscuit.loggable("biscuit:" + id.toUpperCase(Locale.ROOT)));
        assertEquals("biscuit:<not a revocation id, 127 characters>", AuthenticationProviderBiscuit.loggable("biscuit:" + id.substring(1)));
    }

    /** A 64-byte signature whose S is {@code s}: little-endian in the last 32 bytes. */
    private static byte[] signatureWithS(BigInteger s) {
        byte[] signature = new byte[64];
        for (int i = 0; i < 32; i++) {
            signature[32 + i] = s.shiftRight(8 * i).byteValue();
        }
        return signature;
    }

    @Test
    public void testCanonicalSignatureBoundaries() {
        BigInteger order = BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));

        assertTrue(AuthenticationProviderBiscuit.isCanonicalSignature(signatureWithS(BigInteger.ZERO)));
        assertTrue(AuthenticationProviderBiscuit.isCanonicalSignature(signatureWithS(order.subtract(BigInteger.ONE))));
        assertFalse(AuthenticationProviderBiscuit.isCanonicalSignature(signatureWithS(order)));
        assertFalse(AuthenticationProviderBiscuit.isCanonicalSignature(signatureWithS(order.add(order))));
        assertFalse(AuthenticationProviderBiscuit.isCanonicalSignature(signatureWithS(BigInteger.TWO.pow(256).subtract(BigInteger.ONE))));
        assertFalse(AuthenticationProviderBiscuit.isCanonicalSignature(new byte[63]));
        assertFalse(AuthenticationProviderBiscuit.isCanonicalSignature(new byte[65]));
    }

    @Test
    public void testTokenFromHttpParams() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();

        HttpServletRequest request = servletRequest();
        doReturn(rightBiscuit(support.root).serialize_b64url()).when(request).getParameter("token");
        doReturn(null).when(request).getHeader("Authorization");

        AuthenticationState authState = provider.newHttpAuthState(request);
        String subject = provider.authenticate(authState.getAuthDataSource());
        assertThat(subject, new StringStartsWith("biscuit:"));

        provider.close();
    }

    @Test
    public void testTokenFromHttpHeaders() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();

        HttpServletRequest request = servletRequest();
        doReturn("Bearer " + rightBiscuit(support.root).serialize_b64url()).when(request).getHeader("Authorization");

        AuthenticationState authState = provider.newHttpAuthState(request);
        String subject = provider.authenticate(authState.getAuthDataSource());
        assertThat(subject, new StringStartsWith("biscuit:"));

        provider.close();
    }

    @Test
    public void testHttpRequestOfALegacyProxyKeepsItsRoleOnlyWhenAccepted() throws Exception {
        String token = support.adminBiscuit().serialize_b64url();
        String otherToken = support.adminBiscuit().serialize_b64url();
        AuthenticationProviderBiscuit strict = provider(false, false);
        AuthenticationProviderBiscuit rolling = provider(true, false);
        String role = strict.authenticate(commandData(token));
        String legacyRole = "biscuit:" + token;

        // no proxy, or a proxy on 4.1.0: the role names the token
        assertEquals(role, httpRole(rolling, token, null));
        assertEquals(role, httpRole(rolling, token, role));
        // a proxy on 4.0.x: the request keeps the role that proxy gave it, only while the setting is on
        assertEquals(legacyRole, httpRole(rolling, token, legacyRole));
        assertEquals(role, httpRole(strict, token, legacyRole));
        assertEquals(role, httpRole(support.authenticationProvider(), token, legacyRole));
        // the header chooses how the token is named, never which token it is
        assertEquals(role, httpRole(rolling, token, "biscuit:" + otherToken));
        assertEquals(role, httpRole(rolling, token, strict.authenticate(commandData(otherToken))));
        assertEquals(role, httpRole(rolling, token, "someone"));
        // a request without a token does not authenticate
        HttpServletRequest unauthenticated = servletRequest();
        doReturn(legacyRole).when(unauthenticated).getHeader("X-Original-Principal");
        assertThrows(AuthenticationException.class, () -> authenticateHttp(rolling, unauthenticated));
    }

    /** HTTP authentication data that carries {@code token} and, as a proxy sets it, that original principal. */
    private static AuthenticationDataSource httpData(String token, String originalPrincipal) {
        return new AuthenticationDataSource() {
            @Override
            public boolean hasDataFromHttp() {
                return true;
            }

            @Override
            public String getHttpHeader(String name) {
                return switch (name) {
                    case "Authorization" -> "Bearer " + token;
                    case "X-Original-Principal" -> originalPrincipal;
                    default -> null;
                };
            }
        };
    }

    /** Pulsar 5 and the WebSocket service authenticate HTTP data without the servlet hook of Pulsar 4: same roles. */
    @Test
    public void testLegacyRoleSettingsReadTheAuthenticationDataOnly() throws Exception {
        String token = support.adminBiscuit().serialize_b64url();
        String otherToken = support.adminBiscuit().serialize_b64url();
        AuthenticationProviderBiscuit strict = provider(false, false);
        AuthenticationProviderBiscuit accepting = provider(true, false);
        AuthenticationProviderBiscuit announcing = provider(false, true);
        String role = strict.authenticate(commandData(token));
        String legacyRole = "biscuit:" + token;

        assertEquals(role, strict.authenticate(httpData(token, legacyRole)));
        assertEquals(role, accepting.authenticate(httpData(token, null)));
        assertEquals(legacyRole, accepting.authenticate(httpData(token, legacyRole)));
        assertEquals(role, accepting.authenticate(httpData(token, "biscuit:" + otherToken)));
        assertEquals(legacyRole, announcing.authenticate(httpData(token, null)));
        // what a proxy announces wins under either setting, when it is one of the two roles of this very token
        AuthenticationProviderBiscuit both = provider(true, true);
        for (AuthenticationProviderBiscuit misplaced : List.of(announcing, both)) {
            assertEquals(role, misplaced.authenticate(httpData(token, role)));
            assertEquals(legacyRole, misplaced.authenticate(httpData(token, legacyRole)));
            assertEquals(legacyRole, misplaced.authenticate(httpData(token, "biscuit:" + otherToken)));
            assertEquals(legacyRole, misplaced.authenticate(httpData(token, strict.authenticate(commandData(otherToken)))));
        }
        // a binary connection keeps the role that names the token, under either setting
        assertEquals(role, accepting.authenticate(commandData(token)));
        assertEquals(role, announcing.authenticate(commandData(token)));
        // the settings name a token that authenticated, and nothing else
        assertThrows(AuthenticationException.class, () -> announcing.authenticate(httpData("not-a-biscuit", null)));
    }

    @Test
    public void testProxyAnnouncesTheLegacyRoleOnHttpOnlyWhenAsked() throws Exception {
        String token = support.adminBiscuit().serialize_b64url();
        AuthenticationProviderBiscuit announcing = provider(false, true);
        String role = provider(false, false).authenticate(commandData(token));

        // HTTP clients are named as a 4.0.x broker names them
        assertEquals("biscuit:" + token, httpRole(announcing, token, null));
        assertEquals("biscuit:" + token, httpRole(announcing, token, "someone"));
        // unless a proxy in front already names them the new way: the setting landed on a broker, which must not refuse that proxy
        assertEquals(role, httpRole(announcing, token, role));
        // a binary connection keeps the role that names the token
        assertEquals(role, announcing.authenticate(commandData(token)));
        // a token that does not authenticate is still refused
        HttpServletRequest invalid = servletRequest();
        doReturn("Bearer not-a-biscuit").when(invalid).getHeader("Authorization");
        assertThrows(AuthenticationException.class, () -> authenticateHttp(announcing, invalid));
    }

    @Test
    public void testWrongKeyPair() throws Exception {
        AuthenticationProviderBiscuit provider = support.authenticationProvider();
        KeyPair wrongRoot = new KeyPair("D283C7E436D89C544CC2B20C1028A7ADDC18FCED6386A6130465C17B996CD894");

        String signedByWrongRoot = rightBiscuit(wrongRoot).serialize_b64url();
        assertThrows(AuthenticationException.class, () -> provider.authenticate(commandData(signedByWrongRoot)));

        provider.close();
    }
}
