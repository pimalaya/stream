---
cairn: log
change: proxy-url-redaction
landed: 2026-12-06
---

# Proxy URL errors without credentials

`Proxy::from_url` errors embedded the raw proxy URL, password included, and the default proxy logged them at debug for a malformed `all_proxy` or `https_proxy`. An error now shows the URL's scheme, host and port only, and nothing of a URL that fails to parse. The variable lookup moved behind a crate-private `Proxy::from_vars`, a seam for tests.

Capabilities moved: proxy ("Proxy URLs" modified). Three changes of the branch modify "Proxy URLs" from master's text, none with the others' sentences; this one was folded first, then io-proxy-coroutine-v2's text replaced it, then proxy-https-refused's, which composes the three. Its redaction sentence stands in the final text, its subject changed from the log of a malformed variable to its error, and its scenario of a malformed variable's debug record was replaced by proxy-https-refused's scenario of the same variable failing the connection without the password: that debug record no longer exists.

Verified by its tasks: `from_url_errors_show_scheme_host_and_port_only` and `from_vars_logs_a_malformed_variable_without_its_password`, both failing on the code before; the second was renamed by proxy-https-refused to `from_vars_fails_on_a_malformed_variable_without_its_credentials`, the same guarantee asserted on the error.
