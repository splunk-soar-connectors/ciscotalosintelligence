## Cisco Talos Intelligence license for Splunk SOAR (Cloud)

The Cisco Talos Intelligence license is included with your Splunk SOAR (Cloud) license.

## Overview

This app uses the Cisco Talos API that specializes in identifying, analyzing, and mitigating cybersecurity threats.

For additional details, see the [Cisco Talos Intelligence article](https://docs.splunk.com/Documentation/SOAR/current/Playbook/Talos) in the Splunk SOAR documentation.

**Note:** The Cisco Talos Intelligence asset is already configured in your Splunk SOAR (Cloud) deployment.

### TLS certificate trust

The client certificate and private key authenticate the asset to Talos. Server certificate verification remains enabled by default.

When verification is enabled, the connector preserves legacy Talos CA selection: `SSL_CERT_FILE`, then `SSL_CERT_DIR`, then the `certifi` CA bundle. An explicitly configured, unreadable CA file fails the action rather than silently falling back. Disabling server verification does not bypass client-certificate validity checks.

The reputation actions retain `action_result.summary.message` alongside the SDK action message. Existing reputation data paths are unchanged.
