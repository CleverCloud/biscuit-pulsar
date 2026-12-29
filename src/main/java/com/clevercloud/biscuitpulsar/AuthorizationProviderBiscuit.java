package com.clevercloud.biscuitpulsar;

import org.biscuitsec.biscuit.datalog.RunLimits;
import org.biscuitsec.biscuit.error.Error;
import org.biscuitsec.biscuit.token.Authorizer;
import org.biscuitsec.biscuit.token.Biscuit;
import org.apache.pulsar.broker.ServiceConfiguration;
import org.apache.pulsar.broker.authentication.AuthenticationDataSource;
import org.apache.pulsar.broker.authentication.AuthenticationDataSubscription;
import org.apache.pulsar.broker.authorization.AuthorizationProvider;
import org.apache.pulsar.broker.authorization.PulsarAuthorizationProvider;
import org.apache.pulsar.broker.resources.PulsarResources;
import org.apache.pulsar.client.admin.GrantTopicPermissionOptions;
import org.apache.pulsar.client.admin.RevokeTopicPermissionOptions;
import org.apache.pulsar.common.naming.NamespaceName;
import org.apache.pulsar.common.naming.TopicName;
import org.apache.pulsar.common.policies.data.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.naming.AuthenticationException;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;

import static com.clevercloud.biscuitpulsar.formatter.BiscuitFormatter.*;

public class AuthorizationProviderBiscuit implements AuthorizationProvider {
    private static final Logger log = LoggerFactory.getLogger(AuthorizationProviderBiscuit.class);

    final static String CONF_BISCUIT_RUNLIMITS_MAX_FACTS = "biscuitRunLimitsMaxFacts";
    final static String CONF_BISCUIT_RUNLIMITS_MAX_ITERATIONS = "biscuitRunLimitsMaxIterations";
    final static String CONF_BISCUIT_RUNLIMITS_MAX_TIME = "biscuitRunLimitsMaxTimeMillis";

    // Built-in run limits, used for any biscuitRunLimits* key that is absent or blank.
    // TODO: maxTime is tight for a cold JVM (datalog evaluation can exceed it during warmup); raise it or
    //  make brokers set biscuitRunLimitsMaxTimeMillis explicitly.
    static final int DEFAULT_RUNLIMITS_MAX_FACTS = 1000;
    static final int DEFAULT_RUNLIMITS_MAX_ITERATIONS = 100;
    static final long DEFAULT_RUNLIMITS_MAX_TIME_MILLIS = 20;

    /**
     * {@code AuthenticationDataForwarded.getProxiedRequestData()}, or null on the Pulsar versions that do not have
     * it (before 4.0.14 and 4.2.5): the plugin also runs there, so it does not reference the class.
     */
    private static final Method PROXIED_REQUEST_DATA = proxiedRequestDataMethod();

    public ServiceConfiguration conf;
    public PulsarResources pulsarResources;
    private PulsarAuthorizationProvider defaultProvider;
    private boolean legacyRoleAccepted;
    private RunLimits runLimits = new RunLimits(DEFAULT_RUNLIMITS_MAX_FACTS, DEFAULT_RUNLIMITS_MAX_ITERATIONS, Duration.ofMillis(DEFAULT_RUNLIMITS_MAX_TIME_MILLIS));

    public AuthorizationProviderBiscuit() {
    }

    public AuthorizationProviderBiscuit(ServiceConfiguration conf, PulsarResources pulsarResources)
            throws IOException {
        initialize(conf, pulsarResources);
    }

    /**
     * Pulsar instantiates the provider through its no-arg constructor and then calls this, so the
     * {@code biscuitRunLimits*} settings are read here. An absent or blank key (the usual {@code key=} form
     * of broker.conf) takes the built-in default, whatever a previous call set.
     */
    @Override
    public void initialize(ServiceConfiguration conf, PulsarResources pulsarResources) throws IOException {
        this.conf = conf;
        this.pulsarResources = pulsarResources;
        defaultProvider = new PulsarAuthorizationProvider(conf, pulsarResources);
        legacyRoleAccepted = AuthenticationProviderBiscuit.meetsLegacyRole(conf);
        runLimits = new RunLimits(
                (int) longProperty(conf, CONF_BISCUIT_RUNLIMITS_MAX_FACTS, DEFAULT_RUNLIMITS_MAX_FACTS),
                (int) longProperty(conf, CONF_BISCUIT_RUNLIMITS_MAX_ITERATIONS, DEFAULT_RUNLIMITS_MAX_ITERATIONS),
                Duration.ofMillis(longProperty(conf, CONF_BISCUIT_RUNLIMITS_MAX_TIME, DEFAULT_RUNLIMITS_MAX_TIME_MILLIS))
        );
        log.info("Biscuit authorization run limits: maxFacts={}, maxIterations={}, maxTime={}", runLimits.maxFacts, runLimits.maxIterations, runLimits.maxTime);
    }

    RunLimits runLimits() {
        return runLimits;
    }

    private static long longProperty(ServiceConfiguration conf, String key, long defaultValue) {
        Object value = conf.getProperty(key);
        if (value == null || value.toString().isBlank()) {
            return defaultValue;
        }
        return Long.parseLong(value.toString().trim());
    }

    private static Method proxiedRequestDataMethod() {
        try {
            return Class.forName("org.apache.pulsar.broker.authentication.AuthenticationDataForwarded").getMethod("getProxiedRequestData");
        } catch (ReflectiveOperationException | LinkageError e) {
            return null;
        }
    }

    /**
     * The authentication data of the request itself, out of the layers the broker puts around it: the subscription,
     * and the marker of a request authorized for the original principal a proxy announces. Null when there is none.
     */
    private static AuthenticationDataSource requestData(AuthenticationDataSource authenticationData) throws AuthenticationException {
        AuthenticationDataSource data = authenticationData;
        while (true) {
            if (data instanceof AuthenticationDataSubscription subscription) {
                data = subscription.getAuthData();
            } else if (PROXIED_REQUEST_DATA != null && PROXIED_REQUEST_DATA.getDeclaringClass().isInstance(data)) {
                try {
                    data = (AuthenticationDataSource) PROXIED_REQUEST_DATA.invoke(data);
                } catch (ReflectiveOperationException | RuntimeException e) {
                    throw new AuthenticationException("Could not read the proxied request data: " + e);
                }
            } else {
                return data;
            }
        }
    }

    /**
     * The biscuit the request was authenticated with. The role only names the token (see
     * {@link AuthenticationProviderBiscuit#role}), so the token is read from the authentication data and must be
     * the one the role names: behind a proxy, the data can be the proxy's while the role is its client's.
     * It goes through the same validation as at authentication ({@link AuthenticationProviderBiscuit#validBiscuit}).
     * Empty when the data carries no such token.
     */
    private Optional<Biscuit> biscuitOf(String role, AuthenticationDataSource authenticationData) {
        try {
            AuthenticationDataSource requestData = requestData(authenticationData);
            if (requestData == null) {
                return Optional.empty();
            }
            String token = AuthenticationProviderBiscuit.getBearerValue(requestData);
            Biscuit biscuit = AuthenticationProviderBiscuit.validBiscuit(token);
            // during a rolling upgrade the role can be the 4.0.x one, as authentication gives it: over HTTP only,
            // and only the one of the token in the data.
            boolean named = role.equals(AuthenticationProviderBiscuit.role(biscuit))
                    || (legacyRoleAccepted && requestData.hasDataFromHttp() && !requestData.hasDataFromCommand()
                    && role.equals(AuthenticationProviderBiscuit.legacyRole(token)));
            return named ? Optional.of(biscuit) : Optional.empty();
        } catch (AuthenticationException | IllegalArgumentException | NoSuchAlgorithmException | SignatureException
                 | InvalidKeyException | Error ex) {
            log.debug("No usable biscuit in the authentication data of role [{}]", AuthenticationProviderBiscuit.loggable(role), ex);
            return Optional.empty();
        }
    }

    private CompletableFuture<Boolean> authorize(Callable<CompletableFuture<Boolean>> notBiscuitFallback, Boolean withSuperUserFallback,
                                                 String action, String role, AuthenticationDataSource authenticationData,
                                                 Set<String> facts, Set<String> rules, Set<String> checks) {
        if (!role.startsWith(AuthenticationProviderBiscuit.ROLE_PREFIX)) {
            try {
                return notBiscuitFallback.call();
            } catch (Exception ex) {
                log.error("Error during notBiscuitFallback call", ex);
                return CompletableFuture.failedFuture(ex);
            }
        }

        return biscuitOf(role, authenticationData)
                .map(biscuit -> {
                            try {
                                Authorizer authorizer = biscuit.authorizer();
                                authorizer.set_time();
                                authorizer.add_check(adminCheck);
                                for (String fact : facts) authorizer.add_fact(fact);
                                for (String rule : rules) authorizer.add_rule(rule);
                                for (String check : checks) authorizer.add_check(check);
                                authorizer.allow();
                                log.debug(authorizer.print_world());
                                authorizer.authorize(runLimits);
                            } catch (Error ex) {
                                log.debug("BiscuitAuthorization [{}] unauthorized role -> [{}]", action, AuthenticationProviderBiscuit.loggable(role), ex);
                                if (withSuperUserFallback) {
                                    log.debug("Will fallback with isSuperUser check");
                                    return isSuperUser(role, authenticationData, this.conf);
                                } else {
                                    log.debug("No isSuperUSer fallback, returning unauthorized.");
                                    return CompletableFuture.completedFuture(false);
                                }
                            }
                            log.debug("BiscuitAuthorization [{}] authorized.", action);
                            return CompletableFuture.completedFuture(true);
                        })
                .orElseGet(() -> {
                    log.warn("BiscuitAuthorization [{}] refused: the authentication data does not carry the biscuit of role [{}]", action, AuthenticationProviderBiscuit.loggable(role));
                    return CompletableFuture.completedFuture(false);
                });
    }

    @Override
    public CompletableFuture<Boolean> canProduceAsync(TopicName topicName, String role, AuthenticationDataSource authenticationData) {
        return allowTopicOperationAsync(topicName, role, TopicOperation.PRODUCE, authenticationData);
    }

    @Override
    public CompletableFuture<Boolean> canConsumeAsync(TopicName topicName, String role, AuthenticationDataSource authenticationData, String subscription) {
        return allowTopicOperationAsync(topicName, role, TopicOperation.CONSUME, authenticationData);
    }

    @Override
    public CompletableFuture<Boolean> canLookupAsync(TopicName topicName, String role, AuthenticationDataSource authenticationData) {
        return allowTopicOperationAsync(topicName, role, TopicOperation.LOOKUP, authenticationData);
    }

    @Override
    public CompletableFuture<Boolean> allowFunctionOpsAsync(NamespaceName namespaceName, String role, AuthenticationDataSource authenticationData) {
        if (!role.startsWith(AuthenticationProviderBiscuit.ROLE_PREFIX)) {
            return defaultProvider.allowFunctionOpsAsync(namespaceName, role, authenticationData);
        }
        return isSuperUser(role, authenticationData, this.conf);
    }

    @Override
    public CompletableFuture<Boolean> allowSourceOpsAsync(NamespaceName namespaceName, String s, AuthenticationDataSource authenticationDataSource) {
        return null;
    }

    @Override
    public CompletableFuture<Boolean> allowSinkOpsAsync(NamespaceName namespaceName, String s, AuthenticationDataSource authenticationDataSource) {
        return null;
    }

    @Override
    public CompletableFuture<Boolean> isSuperUser(String role, AuthenticationDataSource authenticationData, ServiceConfiguration serviceConfiguration) {
        return authorize(() -> defaultProvider.isSuperUser(role, authenticationData, serviceConfiguration), false, "isSuperUser", role, authenticationData, Set.of(), Set.of(), Set.of());
    }

    // Tenant operations are super-user only for every role: non-biscuit roles are not delegated to the
    // default provider's tenant-admin check.
    @Override
    public CompletableFuture<Boolean> allowTenantOperationAsync(String tenantName, String role, TenantOperation operation, AuthenticationDataSource authData) {
        return isSuperUser(role, authData, this.conf);
    }

    // Cluster-, broker- and cluster-policy-level operations (Pulsar 4.x hooks): super-user only for
    // biscuit roles, as in Pulsar's own PulsarAuthorizationProvider; non-biscuit roles keep the default provider.
    @Override
    public CompletableFuture<Boolean> allowClusterOperationAsync(String clusterName, ClusterOperation operation, String role, AuthenticationDataSource authData) {
        return authorize(() -> defaultProvider.allowClusterOperationAsync(clusterName, operation, role, authData), false, "allowClusterOperationAsync(" + operation + " -> " + clusterName + ")", role, authData, Set.of(), Set.of(), Set.of());
    }

    @Override
    public CompletableFuture<Boolean> allowClusterPolicyOperationAsync(String clusterName, String role, PolicyName policy, PolicyOperation operation, AuthenticationDataSource authData) {
        return authorize(() -> defaultProvider.allowClusterPolicyOperationAsync(clusterName, role, policy, operation, authData), false, "allowClusterPolicyOperationAsync(" + policy + "." + operation + " -> " + clusterName + ")", role, authData, Set.of(), Set.of(), Set.of());
    }

    @Override
    public CompletableFuture<Boolean> allowBrokerOperationAsync(String clusterName, String brokerId, BrokerOperation operation, String role, AuthenticationDataSource authData) {
        return authorize(() -> defaultProvider.allowBrokerOperationAsync(clusterName, brokerId, operation, role, authData), false, "allowBrokerOperationAsync(" + operation + " -> " + clusterName + "/" + brokerId + ")", role, authData, Set.of(), Set.of(), Set.of());
    }

    @Override
    public CompletableFuture<Boolean> allowNamespaceOperationAsync(NamespaceName namespaceName, String role, NamespaceOperation operation, AuthenticationDataSource authData) {
        Set<String> facts = Set.of(
                namespaceFact(namespaceName),
                namespaceOperationFact(operation)
        );
        Set<String> rules = Set.of("right($tenant, $namespace, $operation) <- namespace($tenant, $namespace), namespace_operation($operation), " + namespaceOperations + ".contains($operation)");
        Set<String> checks = Set.of("check if right(" + namespaceFragment(namespaceName) + "," + namespaceOperationFragment(operation) + ")");
        return authorize(() -> defaultProvider.allowNamespaceOperationAsync(namespaceName, role, operation, authData), true, "allowNamespaceOperationAsync(" + operation + " -> " + namespaceName + ")", role, authData, facts, rules, checks);
    }

    @Override
    public CompletableFuture<Boolean> allowNamespacePolicyOperationAsync(NamespaceName namespaceName, PolicyName policy, PolicyOperation operation, String role, AuthenticationDataSource authData) {
        Set<String> facts = Set.of(
                namespaceFact(namespaceName),
                namespacePolicyOperationFact(policy, operation)
        );
        Set<String> rules = Set.of("right($tenant, $namespace, $operation) <- namespace($tenant, $namespace), namespace_operation($operation), " + policiesOperations + ".contains($operation)");
        Set<String> checks = Set.of("check if right(" + namespaceFragment(namespaceName) + "," + namespacePolicyOperationFragment(policy, operation) + ")");
        return authorize(() -> defaultProvider.allowNamespacePolicyOperationAsync(namespaceName, policy, operation, role, authData), true, "allowNamespacePolicyOperationAsync(" + policy + "." + operation + " -> " + namespaceName + ")", role, authData, facts, rules, checks);
    }

    @Override
    public CompletableFuture<Boolean> allowTopicOperationAsync(TopicName topicName, String role, TopicOperation operation, AuthenticationDataSource authData) {
        Set<String> facts = new HashSet<>(Set.of(
                topicFact(topicName),
                topicOperationFact(operation)
        ));
        if (operation.equals(TopicOperation.LOOKUP)) {
            // if produce|consume right is authorized then we authorize lookup
            facts.add(topicOperationFact(TopicOperation.PRODUCE));
            facts.add(topicOperationFact(TopicOperation.CONSUME));
        }

        Set<String> rules = new HashSet<>();
        Set<String> checks = new HashSet<>();
        String actionLog;

        if (authData == null || !authData.hasSubscription() || authData.getSubscription().isEmpty()) {
            rules.add("right($tenant, $namespace, $topic, $operation) <- topic($tenant, $namespace, $topic), topic_operation($operation)," + topicOperations + ".contains($operation)");
            checks.add("check if right(" + topicFragment(topicName) + "," + topicOperationFragment(operation) + ")");
            actionLog = "allowTopicOperationAsync(" + operation + " -> " + topicName + ")";
        } else {
            String subscription = authData.getSubscription();
            facts.add(topicSubscriptionFact(subscription));
            rules.add("right($tenant, $namespace, $topic, $operation, $subscription) <- topic($tenant, $namespace, $topic), topic_operation($operation)," + topicOperations + ".contains($operation), subscription($subscription)");
            checks.add("check if right(" + topicFragment(topicName) + "," + topicOperationFragment(operation) + "," + topicSubscriptionFragment(subscription) + ")");
            actionLog = "allowTopicOperationAsync(" + operation + "-> " + topicName + " using subscription " + subscription + ")";
        }
        return authorize(() -> defaultProvider.allowTopicOperationAsync(topicName, role, operation, authData), true, actionLog, role, authData, facts, rules, checks);
    }

    @Override
    public CompletableFuture<Boolean> allowTopicPolicyOperationAsync(TopicName topicName, String role, PolicyName policy, PolicyOperation operation, AuthenticationDataSource authData) {
        Set<String> facts = Set.of(
                topicFact(topicName),
                topicPolicyOperationFact(policy, operation)
        );
        Set<String> rules = Set.of("right($tenant, $namespace, $topic, $operation) <- topic($tenant, $namespace, $topic), topic_operation($operation), " + policiesOperations + ".contains($operation)");
        Set<String> checks = Set.of("check if right(" + topicFragment(topicName) + "," + topicPolicyOperationFragment(policy, operation) + ")");
        return authorize(() -> defaultProvider.allowTopicPolicyOperationAsync(topicName, role, policy, operation, authData), true, "allowTopicPolicyOperationAsync(" + policy + "." + operation + " -> " + topicName + ")", role, authData, facts, rules, checks);
    }

    // Permission management. Authorization is carried by the biscuit bearer tokens, so Pulsar's own
    // permission store (role ACLs) is never written through this provider: every grant and revoke is refused,
    // for every caller. Reads stay delegated: they never create or widen a permission, and they keep any
    // leftover ACL visible (a leftover still authorizes non-biscuit roles through the default provider).

    static final String PERMISSION_MANAGEMENT_DISABLED =
            "Pulsar permission management is disabled by biscuit-pulsar: authorization is carried by biscuit tokens";

    @Override
    public CompletableFuture<Void> grantPermissionAsync(NamespaceName namespace, Set<AuthAction> actions, String role, String authDataJson) {
        return permissionManagementRefused("grant on namespace " + namespace);
    }

    @Override
    public CompletableFuture<Void> grantPermissionAsync(TopicName topicName, Set<AuthAction> actions, String role, String authDataJson) {
        return permissionManagementRefused("grant on topic " + topicName);
    }

    @Override
    public CompletableFuture<Void> grantPermissionAsync(List<GrantTopicPermissionOptions> options) {
        return permissionManagementRefused("batch grant on topics");
    }

    @Override
    public CompletableFuture<Void> grantSubscriptionPermissionAsync(NamespaceName namespace, String subscriptionName, Set<String> roles, String authDataJson) {
        return permissionManagementRefused("grant on subscription " + subscriptionName + " of " + namespace);
    }

    @Override
    public CompletableFuture<Void> revokePermissionAsync(NamespaceName namespace, String role) {
        return permissionManagementRefused("revoke on namespace " + namespace);
    }

    @Override
    public CompletableFuture<Void> revokePermissionAsync(TopicName topicName, String role) {
        return permissionManagementRefused("revoke on topic " + topicName);
    }

    @Override
    public CompletableFuture<Void> revokePermissionAsync(List<RevokeTopicPermissionOptions> options) {
        return permissionManagementRefused("batch revoke on topics");
    }

    @Override
    public CompletableFuture<Void> revokeSubscriptionPermissionAsync(NamespaceName namespace, String subscriptionName, String role, String authDataJson) {
        return permissionManagementRefused("revoke on subscription " + subscriptionName + " of " + namespace);
    }

    /** Topic deletion cleanup: nothing to clean, since no ACL is written through this provider. */
    @Override
    public CompletableFuture<Void> removePermissionsAsync(TopicName topicName) {
        return CompletableFuture.completedFuture(null);
    }

    /**
     * Pulsar 5 migration of a regular topic to a scalable one: the topic-level grants of the regular topic, which
     * only non-biscuit roles can hold (they predate this provider, or a JWT role relies on them), are copied by the
     * default provider so those roles keep their access on the scalable topic. Biscuit roles need nothing: the
     * {@code topic} fact carries no domain. Not an {@code @Override}: the method does not exist on 4.x, where the
     * broker never calls it, and the default provider of the compile target lacks it, hence the reflection.
     */
    @SuppressWarnings("unchecked")
    public CompletableFuture<Void> copyPermissionsAsync(TopicName sourceTopicName, TopicName targetTopicName) {
        Method copy;
        try {
            copy = defaultProvider.getClass().getMethod("copyPermissionsAsync", TopicName.class, TopicName.class);
        } catch (NoSuchMethodException e) {
            return CompletableFuture.completedFuture(null);
        }
        try {
            return (CompletableFuture<Void>) copy.invoke(defaultProvider, sourceTopicName, targetTopicName);
        } catch (InvocationTargetException e) {
            return CompletableFuture.failedFuture(e.getCause());
        } catch (IllegalAccessException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    @Override
    public CompletableFuture<Map<String, Set<AuthAction>>> getPermissionsAsync(NamespaceName namespaceName) {
        return defaultProvider.getPermissionsAsync(namespaceName);
    }

    @Override
    public CompletableFuture<Map<String, Set<AuthAction>>> getPermissionsAsync(TopicName topicName) {
        return defaultProvider.getPermissionsAsync(topicName);
    }

    @Override
    public CompletableFuture<Map<String, Set<String>>> getSubscriptionPermissionsAsync(NamespaceName namespaceName) {
        return defaultProvider.getSubscriptionPermissionsAsync(namespaceName);
    }

    private static <T> CompletableFuture<T> permissionManagementRefused(String operation) {
        log.warn("Refused Pulsar permission management ({}): authorization is carried by biscuit tokens", operation);
        return CompletableFuture.failedFuture(methodNotAllowed(PERMISSION_MANAGEMENT_DISABLED));
    }

    /**
     * An exception the broker answers with 405 Method Not Allowed and this message. The admin endpoints keep the
     * status of a JAX-RS WebApplicationException, but map IllegalStateException to a misleading 409 "Concurrent
     * modification" and anything else to a 500. The broker's own RestException is built reflectively because its
     * JAX-RS base class is javax.ws.rs on Pulsar 4 and jakarta.ws.rs on Pulsar 5, so the plugin cannot reference
     * either at compile time. Outside a broker (unit tests) this falls back to UnsupportedOperationException.
     */
    static RuntimeException methodNotAllowed(String message) {
        try {
            Object exception = Class.forName("org.apache.pulsar.broker.web.RestException")
                    .getConstructor(int.class, String.class)
                    .newInstance(405, message);
            if (exception instanceof RuntimeException runtimeException) {
                return runtimeException;
            }
        } catch (ReflectiveOperationException | LinkageError e) {
            // not running inside a broker
        }
        return new UnsupportedOperationException(message);
    }

    @Override
    public void close() throws IOException {
        // noop
    }
}