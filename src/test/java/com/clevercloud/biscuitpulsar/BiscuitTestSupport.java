package com.clevercloud.biscuitpulsar;

import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.authentication.AuthenticationDataSubscription;
import org.biscuitsec.biscuit.crypto.KeyPair;
import org.biscuitsec.biscuit.datalog.SymbolTable;
import org.biscuitsec.biscuit.token.Biscuit;
import org.biscuitsec.biscuit.token.builder.Block;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.SecureRandom;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.adminFact;
import static org.biscuitsec.biscuit.crypto.TokenSignature.hex;

/**
 * Shared fixtures for the provider tests: one root key pair per test, biscuit builders around it,
 * the broker configuration that trusts it, and the authenticated role string the authorization
 * provider expects. Tests then only state their checks and their assertions.
 */
final class BiscuitTestSupport {
    private static final Logger log = LoggerFactory.getLogger(BiscuitTestSupport.class);

    static final String TENANT = "tenantTest";
    static final String NAMESPACE = "namespaceTest";
    static final String TOPIC = "topicTest";
    /** {@code tenantTest/namespaceTest} */
    static final String NS = TENANT + "/" + NAMESPACE;
    /** {@code tenantTest/namespaceTest/topicTest} */
    static final String TOPIC_PATH = NS + "/" + TOPIC;

    /** Private key of the root the tokens checked in the tests are signed by. */
    static final String ROOT_KEY = "D283C7E436D89C544CC2B20C1028A7ADDC18FCED6386A6130465C17B996CD893";
    /** {@code right("admin")}, signed by {@link #ROOT_KEY}; its revocation id is listed in src/test/resources/revocation_list.hex.conf. */
    static final String REVOKED_TOKEN = "EnYKDBgDIggKBggEEgIYDRIkCAASIBIC5i4sjzVzUyroatK6hvN8fTRhsjXMw92O-NiROTw9GkCkM_ONsoseifWjIfjgoGdfjP_0aJJIlh9DocoJsTNLoGjbDHkl0rsC2x7iwSYyDA-sa6PHygDUZiiiBXNIyKEJIiIKIFdiZFCflTHBU33dreAhAMAVl-tUQD7K8t80GDYhYnSL";

    /** The token behind each role {@link #authed} returned, as the broker keeps it in the connection's auth data. */
    private static final Map<String, String> TOKENS = new ConcurrentHashMap<>();

    final SecureRandom rng = new SecureRandom();
    final KeyPair root;
    final SymbolTable symbols = Biscuit.default_symbol_table();

    private BiscuitTestSupport(KeyPair root) {
        this.root = root;
    }

    /** A fresh random root key pair. */
    static BiscuitTestSupport randomRoot() {
        return new BiscuitTestSupport(new KeyPair(new SecureRandom()));
    }

    /** A fixed root key pair, for tokens serialized once and checked in. */
    static BiscuitTestSupport withRoot(String privateKeyHex) {
        return new BiscuitTestSupport(new KeyPair(privateKeyHex));
    }

    String publicKeyHex() {
        return hex(root.public_key().key.getAbyte());
    }

    /** A broker configuration whose biscuit root public key is this fixture's. */
    ServiceConfiguration conf() {
        Properties properties = new Properties();
        properties.setProperty(AuthenticationProviderBiscuit.CONF_BISCUIT_PUBLIC_ROOT_KEY, publicKeyHex());
        ServiceConfiguration conf = new ServiceConfiguration();
        conf.setProperties(properties);
        return conf;
    }

    /** An authentication provider initialized against this fixture's root key. */
    AuthenticationProviderBiscuit authenticationProvider() throws Exception {
        AuthenticationProviderBiscuit provider = new AuthenticationProviderBiscuit();
        provider.initialize(conf());
        return provider;
    }

    /** The cluster root token: {@code right("admin")} plus the given checks in the authority block. */
    Biscuit adminBiscuit(String... checks) throws Exception {
        Block authority = new Block();
        authority.add_fact(adminFact);
        for (String check : checks) {
            authority.add_check(check);
        }
        return Biscuit.make(rng, root, authority.build(symbols));
    }

    /**
     * {@code biscuit} with one more block carrying the given checks.
     *
     * <p>Blocks are built against the one symbol table of this support. A second token attenuated from the same
     * parent with names the first one introduced does not carry those names, and its checks never hold: to get
     * another token of the same scope, attenuate the first one again.</p>
     */
    Biscuit attenuate(Biscuit biscuit, String... checks) throws Exception {
        Block block = biscuit.create_block();
        for (String check : checks) {
            block.add_check(check);
        }
        return biscuit.attenuate(rng, root, block.build(symbols));
    }

    /**
     * Runs {@code biscuit} through the authentication provider and returns the role it yields
     * ({@code biscuit:<revocation id>}). As a side effect this sets the static root key the authorization
     * provider reads, so call it before authorizing. The token is kept for {@link #authData(String)}.
     */
    String authed(Biscuit biscuit) throws Exception {
        log.debug(biscuit.print());
        String token = biscuit.serialize_b64url();
        String role = authenticationProvider().authenticate(commandData(token));
        TOKENS.put(role, token);
        return role;
    }

    /** The auth data the broker hands to the authorization provider with {@code role}; null for a role {@link #authed} did not return. */
    static AuthenticationDataSource authData(String role) {
        String token = TOKENS.get(role);
        return token == null ? null : commandData(token);
    }

    /** Auth data as the binary protocol carries it. */
    static AuthenticationDataSource commandData(String token) {
        return new AuthenticationDataSource() {
            @Override
            public boolean hasDataFromCommand() {
                return true;
            }

            @Override
            public String getCommandData() {
                return token;
            }
        };
    }

    /** Auth data as an HTTP request carries it. */
    static AuthenticationDataSource httpData(String token) {
        return new AuthenticationDataSource() {
            @Override
            public boolean hasDataFromHttp() {
                return true;
            }

            @Override
            public String getHttpHeader(String name) {
                return AuthenticationProviderBiscuit.HTTP_HEADER_NAME.equals(name) ? AuthenticationProviderBiscuit.HTTP_HEADER_VALUE_PREFIX + token : null;
            }
        };
    }

    /** Auth data of {@code role}'s consumer bound to {@code subscription}, wrapped as the broker does. */
    static AuthenticationDataSource subscription(String role, String subscription) {
        return new AuthenticationDataSubscription(authData(role), subscription);
    }
}
