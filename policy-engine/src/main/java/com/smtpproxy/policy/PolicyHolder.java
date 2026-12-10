package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Thread-safe holder for the active {@link CustomerPolicy}. The session handler reads
 * from this on every message; {@link PolicyRefreshService} updates it in the background.
 */
public class PolicyHolder {

    private final AtomicReference<CustomerPolicy> ref = new AtomicReference<>();

    public PolicyHolder(CustomerPolicy initial) {
        this.ref.set(initial);
    }

    public CustomerPolicy current() {
        return ref.get();
    }

    public void update(CustomerPolicy next) {
        ref.set(next);
    }
}
