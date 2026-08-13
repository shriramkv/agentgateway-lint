"""Lint rules for agentgateway configuration.

Rules are grouped into structural checks (does the config hold together) and
security/hygiene checks (is it safe and observable). Everything is tolerant of
unknown keys: agentgateway evolves quickly, so unrecognised fields never raise,
they are simply left alone.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from .finding import ERROR, INFO, WARNING, Result

_PROTOCOLS = {"HTTP", "HTTPS", "TCP", "TLS"}
_AUTH_KEYS = {
    "jwtAuth",
    "jwt",
    "mcpAuthentication",
    "mcpAuthorization",
    "authorization",
    "apiKey",
    "apiKeyAuth",
    "basicAuth",
    "extAuthz",
    "oauth",
}
_RATELIMIT_KEYS = {"rateLimit", "localRateLimit", "remoteRateLimit", "tokenRateLimit"}
_ENV_REF = re.compile(r"^\$\{?[A-Z0-9_]+\}?$")


def lint(config: Any) -> Result:
    result = Result()
    if config is None:
        result.fatal = True
        result.add("structure/empty", ERROR, "config is empty")
        return result
    if not isinstance(config, dict):
        result.fatal = True
        result.add(
            "structure/root",
            ERROR,
            "top level must be a mapping, got %s" % type(config).__name__,
        )
        return result

    _check_static(config, result)
    binds = _collect_binds(config, result)
    _check_binds(binds, result)
    return result


def _check_static(config: Dict[str, Any], result: Result) -> None:
    static = config.get("config")
    if isinstance(static, dict):
        admin = static.get("adminAddr")
        if isinstance(admin, str) and admin.startswith(("0.0.0.0", "::")):
            result.add(
                "security/admin-exposed",
                WARNING,
                "adminAddr binds to all interfaces (%s); restrict to loopback in production"
                % admin,
                where="config.adminAddr",
            )
        logging = static.get("logging")
        if not isinstance(logging, dict) or not logging.get("format"):
            result.add(
                "hygiene/logging-format",
                INFO,
                "no logging.format set; structured logging (json) aids observability",
                where="config.logging",
            )


def _collect_binds(config: Dict[str, Any], result: Result) -> List[Dict[str, Any]]:
    binds = config.get("binds")
    gateways = config.get("gateways")
    if not binds and not gateways:
        result.add(
            "structure/no-entrypoints",
            ERROR,
            "config has neither 'binds' nor 'gateways'; nothing will listen",
        )
        return []
    collected: List[Dict[str, Any]] = []
    if isinstance(binds, list):
        collected.extend(b for b in binds if isinstance(b, dict))
    if isinstance(gateways, dict):
        # gateways form: named ports, each a mapping with a port + listener config
        for name, gw in gateways.items():
            if isinstance(gw, dict):
                normalized = dict(gw)
                normalized.setdefault("_name", name)
                collected.append(normalized)
    return collected


def _check_binds(binds: List[Dict[str, Any]], result: Result) -> None:
    seen_ports = {}
    for i, bind in enumerate(binds):
        where = "binds[%d]" % i
        port = bind.get("port")
        if port is None:
            result.add("structure/bind-port", WARNING, "bind has no port", where=where)
        elif not isinstance(port, int) or not (1 <= port <= 65535):
            result.add(
                "structure/bind-port",
                ERROR,
                "port %r is not a valid TCP port (1-65535)" % port,
                where=where,
            )
        else:
            if port in seen_ports:
                result.add(
                    "structure/duplicate-port",
                    ERROR,
                    "port %d is already used by %s" % (port, seen_ports[port]),
                    where=where,
                )
            seen_ports[port] = where

        listeners = bind.get("listeners")
        # gateways form may put listener config inline
        if listeners is None and ("routes" in bind or "protocol" in bind):
            listeners = [bind]
        if not isinstance(listeners, list) or not listeners:
            result.add(
                "structure/no-listeners",
                WARNING,
                "bind has no listeners; it will accept nothing",
                where=where,
            )
            continue
        for j, listener in enumerate(listeners):
            if isinstance(listener, dict):
                _check_listener(listener, "%s.listeners[%d]" % (where, j), result)


def _check_listener(listener: Dict[str, Any], where: str, result: Result) -> None:
    protocol = listener.get("protocol")
    proto_upper = str(protocol).upper() if protocol else "HTTP"
    if protocol is not None and proto_upper not in _PROTOCOLS:
        result.add(
            "structure/protocol",
            WARNING,
            "unknown protocol %r; expected one of %s"
            % (protocol, ", ".join(sorted(_PROTOCOLS))),
            where=where,
        )

    is_tcp = proto_upper in {"TCP", "TLS"}
    routes = listener.get("routes")
    tcp_routes = listener.get("tcpRoutes")

    if is_tcp and routes:
        result.add(
            "structure/route-kind",
            WARNING,
            "%s listener uses 'routes'; TCP/TLS listeners should use 'tcpRoutes'"
            % proto_upper,
            where=where,
        )
    if not is_tcp and tcp_routes:
        result.add(
            "structure/route-kind",
            WARNING,
            "%s listener uses 'tcpRoutes'; HTTP/HTTPS listeners should use 'routes'"
            % proto_upper,
            where=where,
        )

    listener_secured = _has_auth(listener.get("policies"))
    all_routes = []
    if isinstance(routes, list):
        all_routes.extend(routes)
    if isinstance(tcp_routes, list):
        all_routes.extend(tcp_routes)
    if not all_routes:
        result.add(
            "structure/no-routes",
            WARNING,
            "listener has no routes; no traffic will be matched",
            where=where,
        )
    for k, route in enumerate(all_routes):
        if isinstance(route, dict):
            _check_route(
                route,
                "%s.routes[%d]" % (where, k),
                result,
                proto_upper,
                listener_secured,
            )


def _check_route(route, where, result, protocol, listener_secured):
    name = route.get("name")
    if not name:
        result.add(
            "hygiene/route-name",
            INFO,
            "route has no name; names improve logs, metrics, and UI",
            where=where,
        )

    policies = route.get("policies")
    backends = route.get("backends")
    has_direct = isinstance(policies, dict) and "directResponse" in policies

    if not backends and not has_direct:
        result.add(
            "structure/route-no-backend",
            WARNING,
            "route has no backends and no directResponse; requests will not be served",
            where=where,
        )

    _check_cors(policies, where, result)
    _check_hardcoded_secret(route, where, result)

    route_secured = listener_secured or _has_auth(policies)
    rate_limited = _has_rate_limit(policies)

    if isinstance(backends, list):
        for b, backend in enumerate(backends):
            if isinstance(backend, dict):
                _check_backend(
                    backend,
                    "%s.backends[%d]" % (where, b),
                    result,
                    protocol,
                    route_secured,
                    rate_limited,
                )


def _check_backend(backend, where, result, protocol, secured, rate_limited):
    is_ai = "ai" in backend or "llm" in backend
    is_mcp = "mcp" in backend
    is_sensitive = is_ai or is_mcp

    if is_sensitive and not secured:
        kind = "LLM" if is_ai else "MCP"
        result.add(
            "security/unauthenticated-surface",
            WARNING,
            "%s backend is reachable with no auth policy on the route or listener" % kind,
            where=where,
        )
    if is_ai and not rate_limited:
        result.add(
            "security/no-rate-limit",
            WARNING,
            "LLM backend has no rate limit; unbounded use risks denial-of-wallet",
            where=where,
        )
    if is_sensitive and protocol == "HTTP":
        result.add(
            "security/plaintext-transport",
            INFO,
            "sensitive backend exposed over plain HTTP; prefer HTTPS/TLS off-cluster",
            where=where,
        )

    host = backend.get("host")
    if isinstance(host, str) and host and ":" not in host and not is_sensitive:
        result.add(
            "structure/backend-host",
            INFO,
            "static backend host %r has no port; agentgateway expects host:port" % host,
            where=where,
        )


def _check_cors(policies, where, result):
    if not isinstance(policies, dict):
        return
    cors = policies.get("cors")
    if not isinstance(cors, dict):
        return
    origins = cors.get("allowOrigins") or cors.get("allowOrigin") or []
    if isinstance(origins, str):
        origins = [origins]
    wildcard = any(o == "*" for o in origins if isinstance(o, str))
    credentials = bool(cors.get("allowCredentials") or cors.get("credentials"))
    if wildcard and credentials:
        result.add(
            "security/cors-wildcard-credentials",
            ERROR,
            "CORS allows any origin (*) together with credentials; this is unsafe",
            where=where + ".policies.cors",
        )
    elif wildcard:
        result.add(
            "security/cors-wildcard",
            WARNING,
            "CORS allows any origin (*); scope allowOrigins to known callers",
            where=where + ".policies.cors",
        )


def _check_hardcoded_secret(node, where, result, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            child = "%s.%s" % (path, key) if path else key
            if key in ("key", "apiKey", "token", "secret", "password") and isinstance(
                value, str
            ):
                if value and not _ENV_REF.match(value.strip()):
                    result.add(
                        "security/hardcoded-secret",
                        ERROR,
                        "%s looks like a literal secret; reference an env var instead "
                        '(e.g. "$OPENAI_API_KEY")' % key,
                        where="%s.%s" % (where, child),
                    )
            else:
                _check_hardcoded_secret(value, where, result, child)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _check_hardcoded_secret(item, where, result, "%s[%d]" % (path, i))


def _has_auth(policies) -> bool:
    if not isinstance(policies, dict):
        return False
    return any(k in policies for k in _AUTH_KEYS)


def _has_rate_limit(policies) -> bool:
    if not isinstance(policies, dict):
        return False
    return any(k in policies for k in _RATELIMIT_KEYS)
