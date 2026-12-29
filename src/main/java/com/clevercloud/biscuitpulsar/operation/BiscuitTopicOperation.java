package com.clevercloud.biscuitpulsar.operation;

public enum BiscuitTopicOperation {
    LOOKUP,
    PRODUCE,
    CONSUME,

    COMPACT,
    EXPIRE_MESSAGES,
    OFFLOAD,
    PEEK_MESSAGES,
    RESET_CURSOR,
    SKIP,
    TERMINATE,
    //UNLOAD,

    //GRANT_PERMISSION,
    //GET_PERMISSION,
    //REVOKE_PERMISSION,

    //ADD_BUNDLE_RANGE,
    GET_BUNDLE_RANGE,
    //DELETE_BUNDLE_RANGE,

    SUBSCRIBE,
    GET_SUBSCRIPTIONS,
    UNSUBSCRIBE,

    GET_STATS,
    GET_METADATA,
    GET_BACKLOG_SIZE,

    SET_REPLICATED_SUBSCRIPTION_STATUS,
    GET_REPLICATED_SUBSCRIPTION_STATUS,
    // deletes only ledgers every subscription has consumed and retention no longer keeps
    TRIM_TOPIC,
    // Pulsar 5.0 (PIP-475): irreversible, it terminates the regular topic. Matched by name, so the jar
    // still loads on 4.x brokers, which never ask for it.
    MIGRATE_TO_SCALABLE,
}
