# Changelog

## 1.0.3 - 2026-12-28

- `read_config_file` opens the config file as bytes on Windows. Without `O_BINARY` Windows reads it as text, which changes line ends and stops at the byte 0x1A, so a config holding that byte was parsed only up to it and the rest of the file was ignored.

## 1.0.2 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.0.1 - 2026-12-23

- Kept Latin-1 response header values in the middleware.
- Accepted the documented default for `allow_origin_predicate` in the linter.

## 1.0.0 - 2026-11-26

Initial release.

- Strict CORS origin validation, policy enforcement, WSGI and ASGI middleware, configuration auditing, a command line interface, and type information.
