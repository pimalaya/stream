---
cairn: tasks
change: proxy-url-redaction
---

- [x] `Proxy::from_url` errors show scheme, host and port only (parse failure, missing host, unsupported scheme)
- [x] `Proxy::from_vars`, the lookup of `all_proxy` and `https_proxy` behind a function, `from_env` passing the environment
- [x] Tests failing on the code before: `from_url_errors_show_scheme_host_and_port_only`, `from_vars_logs_a_malformed_variable_without_its_password` (a malformed `all_proxy` holding a password: its debug record holds no password)
- [x] CHANGELOG
- [x] Fold with io-free-host when it lands (folded 2026-12-06, with the other changes of the `coroutine-v2` branch)
