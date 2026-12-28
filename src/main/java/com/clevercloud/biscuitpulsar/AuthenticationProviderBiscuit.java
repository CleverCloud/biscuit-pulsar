package com.clevercloud.biscuitpulsar;

import biscuit.format.schema.Schema;
import org.biscuitsec.biscuit.crypto.PublicKey;
import org.biscuitsec.biscuit.error.Error;
import org.biscuitsec.biscuit.token.Biscuit;
import org.biscuitsec.biscuit.token.RevocationIdentifier;
import org.biscuitsec.biscuit.token.UnverifiedBiscuit;
import com.google.common.collect.Sets;
import org.apache.commons.lang3.StringUtils;
import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.*;
import org.apache.pulsar.common.api.AuthData;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.naming.AuthenticationException;
import javax.net.ssl.SSLSession;
import javax.servlet.http.HttpServletRequest;
import java.io.*;
import java.math.BigInteger;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class AuthenticationProviderBiscuit implements AuthenticationProvider {
    private static final Logger log = LoggerFactory.getLogger(AuthenticationProviderBiscuit.class);

    final static String HTTP_HEADER_NAME = "Authorization";
    final static String HTTP_HEADER_VALUE_PREFIX = "Bearer ";

    final static String BISCUIT = "token";

    /** Prefix of the role of a client authenticated with a biscuit. */
    final static String ROLE_PREFIX = "biscuit:";

    final static String CONF_BISCUIT_PUBLIC_ROOT_KEY = "biscuitPublicRootKey";
    final static String CONF_BISCUIT_SUPPORT_JWT = "biscuitSupportJWT";
    final static String CONF_BISCUIT_ACCEPT_LEGACY_ROLE = "biscuitAcceptLegacyRole";
    final static String CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE = "biscuitAnnounceLegacyRole";

    /** The header in which a Pulsar proxy tells the broker the role it gave to the client it forwards a request for. */
    final static String ORIGINAL_PRINCIPAL_HEADER = "X-Original-Principal";

    /** A role that names a token: the prefix and the 64 bytes of an Ed25519 signature in lowercase hexadecimal. */
    private static final Pattern ROLE_NAMING_A_TOKEN = Pattern.compile(ROLE_PREFIX + "[0-9a-f]{128}");

    /** Order L of the Ed25519 base point (RFC 8032, section 5.1). */
    private static final BigInteger ED25519_ORDER = BigInteger.TWO.pow(252).add(new BigInteger("27742317777372353535851937790883648493"));

    static PublicKey rootKey;

    /** The revocation list, null until {@link #initialize} has read it. Set after {@link #rootKey}: read it first. */
    static volatile Set<String> revokedIdentifiers;

    private AuthenticationProviderToken jwtAuthenticator;
    private Boolean isJWTSupported;
    private boolean legacyRoleAccepted;
    private boolean legacyRoleAnnounced;

    public void close() throws IOException {
        // noop
    }

    public void initialize(ServiceConfiguration serviceConfiguration) throws IOException {
        log.info("Initializing Pulsar Biscuit Authentication plugin...");
        log.info("With JWT authentication support?");
        isJWTSupported = Boolean.parseBoolean((String) serviceConfiguration.getProperty(CONF_BISCUIT_SUPPORT_JWT));
        if (isJWTSupported) {
            log.info("JWT authentication support ENABLED.");
            jwtAuthenticator = new AuthenticationProviderToken();
            jwtAuthenticator.initialize(serviceConfiguration);
            log.info("JWT authentication initialized.");
        } else {
            log.info("JWT authentication support DISABLED.");
        }

        legacyRoleAccepted = booleanProperty(serviceConfiguration, CONF_BISCUIT_ACCEPT_LEGACY_ROLE);
        legacyRoleAnnounced = booleanProperty(serviceConfiguration, CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE);
        if (legacyRoleAccepted) {
            log.warn("{}=true: an HTTP request that a proxy announces as biscuit:<token> keeps that role."
                    + " Remove it once no proxy runs 4.0.x or earlier, or sets {}.", CONF_BISCUIT_ACCEPT_LEGACY_ROLE, CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE);
        }
        if (legacyRoleAnnounced) {
            log.warn("{}=true: clients that authenticate over HTTP get the role biscuit:<token>."
                    + " Remove it once every broker runs 4.1.0 or later.", CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE);
        }

        Set<String> revocationList = loadRevocationList();

        log.info("Biscuit authentication configuration...");
        String key = (String) serviceConfiguration.getProperty(CONF_BISCUIT_PUBLIC_ROOT_KEY);
        log.debug("Got biscuit root public key: {}", key);
        try {
            rootKey = new PublicKey(Schema.PublicKey.Algorithm.Ed25519, hexStringToByteArray(key));
            revokedIdentifiers = revocationList;
            log.info("Biscuit authentication initialized.");
        } catch (Exception ex) {
            log.error("Could not decode Biscuit root public key", ex);
            throw new IOException();
        }
    }

    /**
     * This load the revocation list from <code>/etc/biscuit/revocation_list.hex.conf</code>. If the file does not exists
     * it will fallback to the maven resources folder and load the file used for test <code>revocation_list.hex.conf</code>
     *
     * Please note that the Scanner usage if for performance issues.
     * @return the revocation ids of the list, immutable
     * @throws IOException
     */
    private Set<String> loadRevocationList() throws IOException {
        Set<String> identifiers = new HashSet<>();

        String defaultFilePath = "/etc/biscuit/revocation_list.hex.conf";
        File file = new File(defaultFilePath);

        if (file.exists() && !file.isDirectory() && file.canRead()) {
            log.info(String.format("Loading static revocation list from %s...", defaultFilePath));

            FileInputStream inputStream = null;
            Scanner sc = null;
            try {
                inputStream = new FileInputStream(file);
                sc = new Scanner(inputStream, StandardCharsets.UTF_8);
                while (sc.hasNextLine()) {
                    identifiers.add(RevocationIdentifier.from_bytes(hexStringToByteArray(sc.nextLine())).serialize_b64url());
                }

                if (sc.ioException() != null) {
                    throw sc.ioException();
                }
            } finally {
                if (inputStream != null) {
                    inputStream.close();
                }
                if (sc != null) {
                    sc.close();
                }
            }
        } else {
            String fallbackFilePath = "revocation_list.hex.conf";
            log.info(String.format("Loading static revocation list from %s...", fallbackFilePath));
            InputStream revocationListStream = getClass().getClassLoader().getResourceAsStream(fallbackFilePath);
            assert revocationListStream != null;
            InputStreamReader streamReader = new InputStreamReader(revocationListStream, StandardCharsets.UTF_8);
            BufferedReader reader = new BufferedReader(streamReader);
            String line;
            while ((line = reader.readLine()) != null) {
                identifiers.add(RevocationIdentifier.from_bytes(hexStringToByteArray(line)).serialize_b64url());
            }
            reader.close();
            streamReader.close();
            revocationListStream.close();
        }

        log.info(String.format("Loaded revocation list with %s item(s).", identifiers.size()));
        return Set.copyOf(identifiers);
    }

    public String getAuthMethodName() {
        return BISCUIT;
    }

    public String authenticate(AuthenticationDataSource authData) throws AuthenticationException {
        String bearer = getBearerValue(authData);

        String role;
        if (isJWTSupported) {
            try {
                role = parseBiscuit(bearer);
            } catch (AuthenticationException e) {
                log.trace("Biscuit decode failed, backing up to JWT");
                return jwtAuthenticator.authenticate(authData);
            }
        } else {
            role = parseBiscuit(bearer);
        }
        return isNamedAsBefore(bearer, role, authData) ? legacyRole(bearer) : role;
    }

    /**
     * Whether the client that authenticated with the biscuit {@code token} gets the role 4.0.x gave it
     * ({@link #legacyRole}) and not {@code role}, the one that names the token ({@link #role}). Never by default,
     * and never on a binary connection: only over HTTP, under one of the two settings that let a cluster move from
     * 4.0.x one node at a time.
     *
     * <p>A Pulsar proxy forwards an admin request with the token of its client, and tells the broker in
     * {@code X-Original-Principal} which role it gave that client. Pulsar refuses the request unless the broker
     * gives the token that same role, so a proxy and a broker on different versions refuse each other.</p>
     * <ul>
     * <li>{@code biscuitAcceptLegacyRole=true}, on a broker: a request that a proxy announces under the legacy
     * role keeps it. The header is followed only when it is the legacy role of the very token that authenticated
     * the request: it chooses a name for that token, never another token.</li>
     * <li>{@code biscuitAnnounceLegacyRole=true}, on a proxy: a client that authenticates over HTTP gets the
     * legacy role, which a 4.0.x broker computes too and a 4.1.0 broker accepts with the setting above.</li>
     * </ul>
     * <p>Under either setting, what a proxy announces wins when it is one of the two roles of this token: a broker
     * given the proxy's setting by mistake still serves the proxies of both versions.</p>
     * <p>This reads the authentication data and no servlet type, so that it holds on Pulsar 4 ({@code javax.servlet})
     * and on Pulsar 5 ({@code jakarta.servlet}) alike.</p>
     */
    private boolean isNamedAsBefore(String token, String role, AuthenticationDataSource authData) {
        if (!(legacyRoleAccepted || legacyRoleAnnounced) || authData.hasDataFromCommand() || !authData.hasDataFromHttp()) {
            return false;
        }
        String announced = authData.getHttpHeader(ORIGINAL_PRINCIPAL_HEADER);
        if (legacyRole(token).equals(announced)) {
            return true;
        }
        return legacyRoleAnnounced && !role.equals(announced);
    }

    @Override
    public AuthenticationState newAuthState(AuthData authData, SocketAddress remoteAddress, SSLSession sslSession)
            throws AuthenticationException {
        return new OneStageAuthenticationState(authData, remoteAddress, sslSession, this);
    }

    @Override
    public AuthenticationState newHttpAuthState(HttpServletRequest request) throws AuthenticationException {
        return new OneStageAuthenticationState(new HttpServletRequestWrapper(request), this);
    }

    public static String getBearerValue(AuthenticationDataSource authData) throws AuthenticationException {
        if (authData.hasDataFromCommand()) {
            // Authenticate Pulsar binary connection
            return authData.getCommandData();
        } else if (authData.hasDataFromHttp()) {
            // Authentication HTTP request. The format here should be compliant to RFC-6750
            // (https://tools.ietf.org/html/rfc6750#section-2.1). Eg: Authorization: Bearer xxxxxxxxxxxxx
            String httpHeaderValue = authData.getHttpHeader(HTTP_HEADER_NAME);
            if (httpHeaderValue == null || !httpHeaderValue.startsWith(HTTP_HEADER_VALUE_PREFIX)) {
                throw new AuthenticationException("Invalid HTTP Authorization header");
            }

            // Remove prefix
            String bearer = httpHeaderValue.substring(HTTP_HEADER_VALUE_PREFIX.length());
            return validateBearer(bearer);
        } else {
            throw new AuthenticationException("No biscuit credentials passed");
        }
    }

    private static String validateBearer(final String bearer) throws AuthenticationException {
        if (StringUtils.isNotBlank(bearer)) {
            return bearer;
        } else {
            throw new AuthenticationException("Blank Bearer found");
        }
    }

    /**
     * The role of a client authenticated with {@code biscuit}: {@code biscuit:} followed by the revocation
     * identifier of the token's last block, in lowercase hexadecimal.
     *
     * <p>The authorization provider reads the token from the authentication data of the request, and checks that it
     * is the one the role names.</p>
     */
    static String role(Biscuit biscuit) {
        List<RevocationIdentifier> identifiers = biscuit.revocation_identifiers();
        return ROLE_PREFIX + HexFormat.of().formatHex(identifiers.get(identifiers.size() - 1).getBytes());
    }

    /**
     * The role versions up to 4.0.x gave to the client that presented {@code token}. Nodes of those versions still
     * compute it during a rolling upgrade, see {@link #isNamedAsBefore}.
     */
    static String legacyRole(String token) {
        return ROLE_PREFIX + token;
    }

    /**
     * {@code role} as the plugin writes it in a log: a role in the {@code biscuit:<revocation id>} form as it is,
     * any other biscuit role in a short form.
     */
    static String loggable(String role) {
        if (role == null || ROLE_NAMING_A_TOKEN.matcher(role).matches()) {
            return role;
        }
        return role.startsWith(ROLE_PREFIX) ? ROLE_PREFIX + "<not a revocation id, " + (role.length() - ROLE_PREFIX.length()) + " characters>" : role;
    }

    /** Whether a node with this configuration can be handed a legacy role: see {@link #isNamedAsBefore}. */
    static boolean meetsLegacyRole(ServiceConfiguration conf) {
        return booleanProperty(conf, CONF_BISCUIT_ACCEPT_LEGACY_ROLE) || booleanProperty(conf, CONF_BISCUIT_ANNOUNCE_LEGACY_ROLE);
    }

    private static boolean booleanProperty(ServiceConfiguration conf, String key) {
        Object value = conf.getProperty(key);
        return value != null && Boolean.parseBoolean(value.toString().trim());
    }

    /**
     * Whether {@code signature} is a canonical Ed25519 signature, as RFC 8032 section 5.1.7 defines it: 64 bytes,
     * with S (the last 32, little-endian) lower than L.
     */
    static boolean isCanonicalSignature(byte[] signature) {
        if (signature.length != 64) {
            return false;
        }
        byte[] s = new byte[32];
        for (int i = 0; i < s.length; i++) {
            s[i] = signature[63 - i];
        }
        return new BigInteger(1, s).compareTo(ED25519_ORDER) < 0;
    }

    /** Whether the signature of every block of {@code biscuit} is canonical. */
    static boolean hasCanonicalSignatures(Biscuit biscuit) {
        return biscuit.revocation_identifiers().stream().map(RevocationIdentifier::getBytes).allMatch(AuthenticationProviderBiscuit::isCanonicalSignature);
    }

    /**
     * The biscuit {@code token} encodes, once validated: signed by the root key, with canonical signatures only
     * ({@link #hasCanonicalSignatures}), and with no block in the revocation list. Authentication and authorization
     * both validate a token here.
     */
    static Biscuit validBiscuit(String token) throws AuthenticationException, NoSuchAlgorithmException, SignatureException, InvalidKeyException, Error {
        Set<String> revoked = revokedIdentifiers;
        if (revoked == null) {
            throw new AuthenticationException("Biscuit revocation list is not loaded.");
        }
        Biscuit biscuit = Biscuit.from_b64url(token, rootKey);
        if (!hasCanonicalSignatures(biscuit)) {
            throw new AuthenticationException("Biscuit has a non-canonical signature.");
        }
        Set<String> biscuitRevocationIdentifiers = biscuit.revocation_identifiers().stream().map(RevocationIdentifier::serialize_b64url).collect(Collectors.toSet());
        if (!Sets.intersection(revoked, biscuitRevocationIdentifiers).isEmpty()) {
            throw new AuthenticationException("Biscuit has been revoked.");
        }
        return biscuit;
    }

    private String parseBiscuit(final String biscuitB64Url) throws AuthenticationException {
        try {
            Biscuit biscuit = validBiscuit(biscuitB64Url);
            log.trace("Deserialized biscuit");
            return role(biscuit);
        } catch (IllegalArgumentException | NoSuchAlgorithmException | SignatureException | InvalidKeyException |
                 Error e) {
            log.error("Error during parsing biscuit from b64, let's convert it to AuthenticationException", e);
            throw new AuthenticationException(e.toString());
        }
    }

    // using that instead of Hex.decodeHex from commons-codec because there's an incompatibility with Pulsar's dependencies
    public static byte[] hexStringToByteArray(String hex) {
        int l = hex.length();
        byte[] data = new byte[l / 2];
        for (int i = 0; i < l; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    private static final class HttpServletRequestWrapper extends javax.servlet.http.HttpServletRequestWrapper {
        private final HttpServletRequest request;

        public HttpServletRequestWrapper(HttpServletRequest request) {
            super(request);
            this.request = request;
        }

        @Override
        public String getHeader(String name) {
            // The browser javascript WebSocket client couldn't add the auth param to the request header, use the
            // query param `token` to transport the auth token for the browser javascript WebSocket client.
            if (name.equals(HTTP_HEADER_NAME) && request.getHeader(HTTP_HEADER_NAME) == null) {
                String token = request.getParameter(BISCUIT);
                if (token != null) {
                    return !token.startsWith(HTTP_HEADER_VALUE_PREFIX) ? HTTP_HEADER_VALUE_PREFIX + token : token;
                }
            }
            return super.getHeader(name);
        }
    }
}
