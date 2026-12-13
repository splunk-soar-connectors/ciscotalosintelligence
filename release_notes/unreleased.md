**Unreleased**

* This release requires Splunk SOAR Cloud 7.0.0 or later and uses Python 3.13. If your deployment cannot meet these requirements, stay on Cisco Talos Intelligence 1.0.17 until you can upgrade.
* Migrate to Splunk SOAR SDK 10.1.0. The IP, domain, and URL reputation actions retain their action identifiers, output fields, and `action_result.summary.message` datapath.
* Add the `make request` action to call a relative endpoint on the configured Talos API and return the HTTP status code and response body.
* Preserve existing Talos certificate and CA trust settings during upgrade. The connector migrates cached taxonomies and remembered certificate validity records.
* Reputation actions report an explicit failure when Talos returns missing or malformed results.
