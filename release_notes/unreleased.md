**Unreleased**

* Convert Cisco Talos Intelligence from BaseConnector to the SOAR SDK, retaining the legacy reputation data fields and `action_result.summary.message` datapath.
* Use SOAR SDK 8.0.2 or newer with HTTPX2 and its HTTP/2 dependencies, and register Talos actions explicitly.
* Restore installation-based identity, certificate validity and revocation handling, legacy state migration, taxonomy caching/version refresh, and bounded retries for transient failures.
* Preserve legacy CA trust selection, reject missing reputation results, preserve distinct category labels, and merge generic request query parameters correctly.
